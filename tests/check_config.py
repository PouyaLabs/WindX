"""Run by the release workflow: the downloaded engine must accept the config in every mode."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("PYACCESS_DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

sys.path.insert(0, str(Path(__file__).resolve().parent))

import netfix  # noqa: E402
import protocols  # noqa: E402
from config_builder import ResolvedHost, build_config, build_test_config  # noqa: E402
from paths import ENGINE_EXE  # noqa: E402
from sample_profile import PROFILE  # noqa: E402

hosts = [ResolvedHost("a.example.com", "203.0.113.1"), ResolvedHost("b.example.com", "203.0.113.2")]


def check(name, make):
    path = Path(tempfile.mkdtemp()) / "config.json"
    path.write_text(json.dumps(make(str(path) + ".log")))
    subprocess.run([str(ENGINE_EXE), "check", "-c", str(path)], check=True)
    print("config ok:", name)


for mode in netfix.MODES:
    check(mode, lambda log: build_config(hosts, "u", "p", log, ["python"], mode=mode))

# every protocol, with a made-up profile and keys
private, public = protocols.engine_keypair(str(ENGINE_EXE))
profile = protocols.parse_ovpn(PROFILE)
tunnels = [protocols.Tunnel(protocols.openvpn_endpoint(profile, "203.0.113.1", 443, network, "u", "p", "a.example.com"))
           for network in ("udp", "tcp")]
tunnels.append(protocols.Tunnel(protocols.wireguard_endpoint(private, "100.64.0.2", "203.0.113.1", 443, public,
                                                             public, ["0.0.0.0/0"])))
for tunnel in tunnels:
    check(tunnel.config["type"], lambda log: build_config([], "", "", log, ["python"], tunnel=tunnel))
    check(tunnel.config["type"] + " test", lambda log: build_test_config([(tunnel, 20901), (tunnel, 20902)], log))

# IKEv2 is Windows' own client: make sure Windows accepts the commands (nothing is dialled).
# Reported, not fatal: a build machine without the VPN service must not stop a release.
if os.name == "nt":
    import ikev2  # noqa: E402

    try:
        ikev2.create("example.com")
        ikev2.remove()
        print("config ok: ikev2")
    except OSError as e:
        print(f"::warning::IKEv2 entry could not be created on this machine: {e}")
