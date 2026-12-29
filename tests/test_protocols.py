import base64
import os
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("PYACCESS_DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import benchmark
import ikev2
import net_utils  # noqa: E402
import protocols  # noqa: E402
import relay  # noqa: E402
from config_builder import build_config, build_test_config  # noqa: E402
from sample_profile import PROFILE, TEST_PEM  # noqa: E402

KEY = base64.b64encode(b"k" * 32).decode()
NODES = [{"id": 7, "groups": [{"id": 70, "city": "Frankfurt", "wg_pubkey": KEY, "ovpn_x509": "fra.example",
                               "nodes": [{"ip": "203.0.113.1", "ip2": "203.0.113.2", "ip3": "203.0.113.3",
                                          "hostname": "a.example.com", "weight": 1},
                                         {"ip": "203.0.113.4", "hostname": "b.example.com", "weight": 5}]}]}]
PORTS = {"portmap": [{"heading": "UDP", "use": "ip2", "ports": ["80", "443"]},
                     {"heading": "Stealth", "use": "ip3", "ports": ["8443"]},
                     {"heading": "WireGuard", "use": "hostname", "ports": ["1194", "65142"]}]}
DC = SimpleNamespace(id=70, tunnel_hostnames=["a.example.com"], display_name="Frankfurt")


def fake_api(name, *args):
    return {"get_node_list": NODES, "get_port_map": PORTS,
            "get_openvpn_profile": base64.b64encode(PROFILE.encode()).decode(),
            "get_openvpn_credentials": SimpleNamespace(username="u", password="p"),
            "get_ikev2_credentials": SimpleNamespace(username="u", password="p"),
            "wg_init": {"config": {"HashedCIDR": ["100.64.0.0/10"], "PresharedKey": KEY,
                                   "AllowedIPs": "0.0.0.0/0, ::/0"}},
            "wg_connect": {}}[name]


def provider():
    session = SimpleNamespace(username="me", session_auth_hash="h")
    keys = SimpleNamespace(get=lambda _user: {"private": KEY, "public": KEY, "device": "d"})
    return protocols.Provider(fake_api, session, SimpleNamespace(username="x", password="y"), keys)


def setUpModule():  # no lookups or handshakes from the tests
    for target, value in (("protocols.resolve_one", lambda _h: "203.0.113.9"),
                          ("netfix.mode_order", lambda *_a: ["plain"])):
        patcher = mock.patch(target, value)
        patcher.start()
        unittest.addModuleCleanup(patcher.stop)


class Parsing(unittest.TestCase):
    def test_server_list(self):
        group = protocols.parse_groups(NODES)[70]
        self.assertEqual([n.hostname for n in group.nodes], ["b.example.com", "a.example.com"])
        self.assertEqual(group.nodes[0].ips, ("203.0.113.4",) * 3)  # missing ip2/ip3 fall back to ip

    def test_port_list(self):
        ports = protocols.parse_portmap(PORTS)
        self.assertEqual(ports["udp"], (1, 443))
        self.assertEqual(ports["stealth"], (2, 8443))
        self.assertEqual(ports["wireguard"], (0, 1194))
        self.assertEqual(protocols.parse_portmap(None), protocols.FALLBACK_PORTS)

    def test_profile(self):
        p = protocols.parse_ovpn(protocols.decode_profile(base64.b64encode(PROFILE.encode()).decode()))
        self.assertEqual(p["tls"]["certificate"][0], "-----BEGIN CERTIFICATE-----")
        self.assertEqual(p["tls"]["control_wrap"]["type"], "tls_auth")
        self.assertEqual(p["tls"]["control_wrap"]["direction"], "client")
        self.assertEqual(p["auth"], "SHA512")
        self.assertIn("AES-256-CBC", p["data_ciphers"])
        self.assertEqual(p["compression_lzo"], "adaptive")
        with self.assertRaises(protocols.ProtocolError):
            protocols.decode_profile("nothing here")

    def test_wireguard_address_stays_in_the_range(self):
        import ipaddress
        address = protocols.wg_address("100.64.0.0/10", KEY)
        self.assertIn(ipaddress.ip_address(address), ipaddress.ip_network("100.64.0.0/10"))
        self.assertEqual(address, protocols.wg_address("100.64.0.0/10", KEY))


class Tunnels(unittest.TestCase):
    def test_each_protocol(self):
        p = provider()
        udp = p.tunnel("udp", DC)
        self.assertEqual((udp.config["server"], udp.config["server_port"]), ("203.0.113.4", 443))
        self.assertEqual(udp.config["tls"]["server_name"], "fra.example")
        wg = p.tunnel("wireguard", DC, 1)
        self.assertEqual(wg.config["peers"][0]["address"], "203.0.113.1")
        self.assertEqual(wg.config["peers"][0]["allowed_ips"], ["0.0.0.0/0"])
        stealth = p.tunnel("stealth", DC, 1)
        try:
            self.assertEqual(stealth.config["server"], "127.0.0.1")
            self.assertEqual(stealth.server_ip, "203.0.113.3")
            config = build_config([], "", "", "log", ["app"], tunnel=stealth)
            self.assertEqual(config["inbounds"][0]["route_exclude_address"], ["203.0.113.3/32"])
        finally:
            stealth.close()

    def test_config_with_a_tunnel(self):
        config = build_config([], "", "", "log", ["app"], tunnel=provider().tunnel("tcp", DC))
        self.assertEqual(config["endpoints"][0]["tag"], "proxy")
        self.assertEqual([o["tag"] for o in config["outbounds"]], ["direct"])
        self.assertNotIn({"network": "udp", "action": "reject", "no_drop": True}, config["route"]["rules"])

    def test_test_config_keeps_listeners_apart(self):
        p = provider()
        config = build_test_config([(p.tunnel("udp", DC), 1001), (p.tunnel("udp", DC, 1), 1002)], "log")
        self.assertEqual([i["listen_port"] for i in config["inbounds"]], [1001, 1002])
        self.assertNotIn("tun", [i["type"] for i in config["inbounds"]])
        self.assertIn({"inbound": ["in-1"], "action": "route", "outbound": "t-1"}, config["route"]["rules"])


class Choosing(unittest.TestCase):
    def result(self, name, *speeds):
        return benchmark.Result(name, [benchmark.Sample(str(i), s, 100 if s else None) for i, s in enumerate(speeds)])

    def test_average_counts_failures(self):
        fast_but_flaky = self.result("udp", 900, 0, 0, 0)
        steady = self.result("tcp", 300, 300, 300, 300)
        self.assertEqual(benchmark.best_of([fast_but_flaky, steady]), "tcp")

    def test_nothing_works(self):
        with self.assertRaises(benchmark.NothingWorks):
            benchmark.best_of([self.result("udp", 0, 0)])

    @unittest.skipIf(os.name == "nt", "needs a script as the engine")
    def test_run_with_a_stand_in_engine(self):
        engine = Path(tempfile.mkdtemp()) / "engine"
        engine.write_text(f"#!{sys.executable}\nimport json, sys, time\n"
                          "cfg = json.load(open(sys.argv[3]))\n"
                          "open(cfg['log']['output'], 'w').write('sing-box started')\ntime.sleep(60)\n")
        engine.chmod(0o755)
        seen = []
        with mock.patch.object(benchmark, "first_reply", lambda port, c: 50), \
                mock.patch.object(benchmark, "page_speed", lambda port: 2048.0), \
                mock.patch.object(benchmark.ikev2, "connect") as dial, \
                mock.patch.object(benchmark.ikev2, "disconnect") as hang_up:
            results = benchmark.run(str(engine), provider(), [("Frankfurt", DC)] * 5,
                                    lambda done, text: seen.append(done), lambda: False,
                                    protocols.PROTOCOLS)
        self.assertEqual((dial.call_count, hang_up.call_count), (4, 4))
        self.assertEqual(dial.call_args.args[0].host, "b.example.com")  # the heaviest node
        self.assertEqual([r.protocol for r in results], list(protocols.PROTOCOLS))
        self.assertTrue(all(len(r.samples) == 4 for r in results))
        self.assertEqual([r.working for r in results], [4] * len(protocols.PROTOCOLS), benchmark.report(results))
        self.assertEqual(seen[-1], 1.0)


class Ikev2(unittest.TestCase):
    def test_password_is_not_in_the_script_and_server_goes_by_environment(self):
        done = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(ikev2, "WINDOWS", True), \
                mock.patch.object(ikev2.subprocess, "run", return_value=done) as run:
            ikev2.connect(ikev2.IkeTunnel("a.example.com", "user", "secret"))
            self.assertTrue(net_utils.system_route)
            ikev2.disconnect()
        self.assertFalse(net_utils.system_route)
        create = run.call_args_list[1]
        self.assertEqual(create.kwargs["env"]["WINDBRO_SERVER"], "a.example.com")
        self.assertNotIn("secret", " ".join(create.args[0]))
        self.assertEqual(run.call_args_list[2].args[0], ["rasdial", ikev2.NAME, "user", "secret"])

    def test_windows_error_is_reported(self):
        def run(args, **_):
            failed = args[0] == "rasdial" and len(args) == 4
            return mock.Mock(returncode=809 if failed else 0, stdout="Remote Access error 809", stderr="")

        with mock.patch.object(ikev2, "WINDOWS", True), mock.patch.object(ikev2.subprocess, "run", run):
            with self.assertRaisesRegex(OSError, "809"):
                ikev2.connect(ikev2.IkeTunnel("a.example.com", "u", "p"))
        self.assertFalse(net_utils.system_route)


class Relays(unittest.TestCase):
    """Against a small TLS server on this computer that echoes what it gets."""

    def serve(self, websocket: bool):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.TemporaryDirectory() as tmp:
            pem = Path(tmp) / "both.pem"
            pem.write_text(TEST_PEM)
            context.load_cert_chain(pem)
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)

        def run():
            conn, _ = server.accept()
            with context.wrap_socket(conn, server_side=True) as tls:
                buffer = bytearray()
                if websocket:
                    head = b""
                    while b"\r\n\r\n" not in head:
                        head += tls.recv(4096)
                    assert head.startswith(b"GET /tcp/127.0.0.1/1194 ")
                    tls.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
                while data := tls.recv(65536):
                    if not websocket:
                        tls.sendall(data)
                        continue
                    buffer += data
                    for _opcode, payload in relay.ws_parse(buffer):  # answer unmasked, as a server does
                        head2 = bytes([0x82, len(payload)]) if len(payload) < 126 else \
                            bytes([0x82, 126]) + len(payload).to_bytes(2, "big")
                        tls.sendall(head2 + payload)

        threading.Thread(target=run, daemon=True).start()
        return server.getsockname()[1]

    def echo(self, kind):
        r = relay.Relay(kind, "127.0.0.1", self.serve(kind == "wstunnel"), "a.example.com")
        self.addCleanup(r.close)
        data = os.urandom(3000)
        with socket.create_connection(("127.0.0.1", r.port), timeout=5) as s:
            s.sendall(data)
            got = b""
            while len(got) < len(data):
                got += s.recv(4096)
        self.assertEqual(got, data)

    def test_stealth(self):
        self.echo("stealth")

    def test_wstunnel(self):
        self.echo("wstunnel")

    def test_frames(self):
        buffer = bytearray(relay.ws_frame(b"x" * 70000))
        self.assertEqual(relay.ws_parse(buffer), [(2, b"x" * 70000)])
        self.assertEqual(buffer, bytearray())


if __name__ == "__main__":
    unittest.main()
