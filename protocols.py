"""The VPN protocols: what each server needs, as sing-box configuration.

Server details, port list, OpenVPN profile and WireGuard registration follow the requests of
Windscribe's open-source apps. IKEv2 is not here: sing-box has no IKEv2.
"""
from __future__ import annotations

import base64
import os
import hashlib
import ipaddress
import json
import logging
import re
import subprocess
import threading
import uuid
from dataclasses import dataclass
from typing import Optional

import netfix
from net_utils import resolve_one
from platform_utils import NO_WINDOW, write_private
from ikev2 import IkeTunnel
from relay import Relay

log = logging.getLogger("protocols")

PROTOCOLS = ("proxy", "wireguard", "udp", "tcp", "stealth", "wstunnel", "ikev2")
# IKEv2 is the operating system's own client: here that means Windows
AVAILABLE = PROTOCOLS if os.name == "nt" else PROTOCOLS[:-1]
LABELS = {"proxy": "HTTPS proxy", "wireguard": "WireGuard", "udp": "OpenVPN UDP", "tcp": "OpenVPN TCP",
          "stealth": "Stealth", "wstunnel": "WStunnel", "ikev2": "IKEv2"}
HEADINGS = {"wireguard": "WireGuard", "udp": "UDP", "tcp": "TCP", "stealth": "Stealth", "wstunnel": "WStunnel"}
# used only when the port list can't be fetched: which of a node's addresses, and the port
FALLBACK_PORTS = {"wireguard": (0, 443), "udp": (1, 443), "tcp": (1, 443), "stealth": (2, 443),
                  "wstunnel": (2, 443)}


class ProtocolError(Exception):
    pass


@dataclass(frozen=True)
class Node:
    hostname: str
    ips: tuple  # (ip, ip2, ip3)
    weight: int


@dataclass(frozen=True)
class Group:
    id: int
    wg_pubkey: str
    x509: str
    nodes: tuple  # highest weight first


@dataclass
class Tunnel:
    config: dict                 # a sing-box endpoint or outbound, without its "tag"
    endpoint: bool = True        # False: an outbound
    carries_udp: bool = True
    relay: Optional[Relay] = None
    server_ip: str = ""

    def close(self) -> None:
        if self.relay:
            self.relay.close()


# ---------- parsing ----------

def parse_groups(data) -> dict:
    """The mobile server list: group id -> Group."""
    out = {}
    for loc in data if isinstance(data, list) else []:
        for g in (loc.get("groups") or []) if isinstance(loc, dict) else []:
            if not isinstance(g, dict):
                continue
            nodes = []
            for n in g.get("nodes") or g.get("hosts") or []:
                if not isinstance(n, dict) or not n.get("hostname") or not n.get("ip"):
                    continue
                ip = str(n["ip"])
                nodes.append(Node(str(n["hostname"]), (ip, str(n.get("ip2") or ip), str(n.get("ip3") or ip)),
                                  int(n.get("weight") or 1)))
            if nodes:
                gid = int(g.get("id") or 0)
                out[gid] = Group(gid, str(g.get("wg_pubkey") or ""), str(g.get("ovpn_x509") or ""),
                                 tuple(sorted(nodes, key=lambda n: -n.weight)))
    return out


def parse_portmap(data) -> dict:
    """protocol -> (address index, port)."""
    out = dict(FALLBACK_PORTS)
    items = data.get("portmap") if isinstance(data, dict) else None
    for proto, heading in HEADINGS.items():
        for item in items or []:
            if not isinstance(item, dict) or item.get("heading") != heading:
                continue
            ports = [int(p) for p in item.get("ports") or [] if str(p).isdigit()]
            if ports:
                index = {"ip2": 1, "ip3": 2}.get(item.get("use"), 0)
                out[proto] = (index, 443 if 443 in ports else ports[0])
    return out


def decode_profile(text: str) -> str:
    """ServerConfigs answers with the OpenVPN profile in base64."""
    try:
        decoded = base64.b64decode(text.strip(), validate=False).decode("utf-8")
        if "<ca>" in decoded:
            return decoded
    except (ValueError, UnicodeDecodeError):
        pass
    if "<ca>" not in text:
        raise ProtocolError("The OpenVPN profile from the server has no certificate.")
    return text


def parse_ovpn(text: str) -> dict:
    """The parts of an OpenVPN profile that sing-box needs."""
    blocks = {name: body.strip().splitlines() for name, body in
              re.findall(r"<([a-z0-9-]+)>\s*(.*?)\s*</\1>", text, re.S)}
    words: dict = {}
    for line in re.sub(r"<([a-z0-9-]+)>.*?</\1>", "", text, flags=re.S).splitlines():
        parts = line.split()
        if parts and parts[0][0] not in "#;":
            words[parts[0]] = parts[1:]
    if "ca" not in blocks:
        raise ProtocolError("The OpenVPN profile has no certificate.")

    tls: dict = {"certificate": blocks["ca"]}
    for block, kind in (("tls-crypt-v2", "tls_crypt_v2"), ("tls-crypt", "tls_crypt"), ("tls-auth", "tls_auth")):
        if block in blocks:
            key = [line for line in blocks[block] if not line.startswith("#")]
            wrap = {"type": kind, "key": key}
            direction = (words.get("key-direction") or [None])[0]
            if kind == "tls_auth" and direction in ("0", "1"):
                wrap["direction"] = "server" if direction == "0" else "client"
            tls["control_wrap"] = wrap
            break
    out: dict = {"tls": tls}

    ciphers = ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"]
    listed = (words.get("data-ciphers") or words.get("ncp-ciphers") or [""])[0].split(":")
    single = (words.get("data-ciphers-fallback") or words.get("cipher") or [""])[0]
    for c in [*listed, single]:
        if c and c.upper() not in ciphers:
            ciphers.append(c.upper())
    out["data_ciphers"] = ciphers
    if single:
        out["data_ciphers_fallback"] = single.upper()
    if words.get("auth"):
        out["auth"] = words["auth"][0].upper()
    if "comp-lzo" in words:
        out["compression_lzo"] = (words["comp-lzo"] or ["adaptive"])[0]
        out["allow_compression"] = "asym"
    elif words.get("compress"):
        out["compression"] = words["compress"][0]
        out["allow_compression"] = "asym"
    return out


def openvpn_endpoint(profile: dict, server: str, port: int, network: str, user: str, password: str,
                     x509: str) -> dict:
    tls = dict(profile["tls"])
    if x509:
        tls.update(server_name=x509, server_name_type="name")
    return {"type": "openvpn-client", "server": server, "server_port": port, "network": network,
            "username": user, "password": password,
            **{k: v for k, v in profile.items() if k != "tls"}, "tls": tls,
            "route_no_pull": True, "ping_interval": "10s", "ping_restart": "60s"}


def wg_address(cidr: str, public_key: str) -> str:
    """The address this key gets inside the server's range (as the official app computes it)."""
    net = ipaddress.IPv4Network(cidr, strict=False)
    digest = hashlib.sha256(base64.b64decode(public_key)).digest()
    host = int.from_bytes(digest[:4], "big") & int(net.hostmask)
    return str(ipaddress.IPv4Address(int(net.network_address) | host))


def wireguard_endpoint(private_key: str, address: str, server: str, port: int, peer_key: str,
                       preshared: str, allowed: list) -> dict:
    peer = {"address": server, "port": port, "public_key": peer_key,
            "allowed_ips": allowed or ["0.0.0.0/0"], "persistent_keepalive_interval": 25}
    if preshared:
        peer["pre_shared_key"] = preshared
    return {"type": "wireguard", "system": False, "mtu": 1280, "address": [f"{address}/32"],
            "private_key": private_key, "peers": [peer]}


# ---------- WireGuard keys ----------

def engine_keypair(engine: str) -> tuple:
    out = subprocess.run([engine, "generate", "wg-keypair"], capture_output=True, text=True, timeout=20,
                         creationflags=NO_WINDOW, check=True).stdout
    found = dict(re.findall(r"(PrivateKey|PublicKey):\s*(\S+)", out))
    return found["PrivateKey"], found["PublicKey"]


class KeyStore:
    """One WireGuard key per Windscribe account, kept: an account has only a few key slots."""

    def __init__(self, path, crypt, generate):
        self.path, self._crypt, self._generate = path, crypt, generate
        self._lock = threading.Lock()

    def get(self, username: str) -> dict:
        with self._lock:
            try:
                data = json.loads(self._crypt(self.path.read_bytes(), False))
            except Exception:  # noqa: BLE001 - missing or unreadable: make new keys
                data = {}
            if username not in data:
                private, public = self._generate()
                data[username] = {"private": private, "public": public, "device": uuid.uuid4().hex}
                write_private(self.path, self._crypt(json.dumps(data).encode(), True))
            return data[username]


# ---------- putting it together ----------

class Provider:
    """Everything needed to build a tunnel for one account. Fetched once, then reused. Blocking."""

    def __init__(self, call, session, creds, keys: KeyStore, net_mode: tuple = ("auto", "plain")):
        """call(name, *args) runs a WindscribeApi method."""
        self.call, self.session, self.creds, self.keys = call, session, creds, keys
        self.net_mode = net_mode  # (setting, last that worked), for the HTTPS proxy
        self._memo: dict = {}
        self._lock = threading.RLock()

    def _once(self, key, make):
        with self._lock:
            if key not in self._memo:
                try:
                    self._memo[key] = (make(), None)
                except Exception as e:  # noqa: BLE001 - don't ask again for every server
                    self._memo[key] = (None, e)
            value, error = self._memo[key]
        if error:
            raise error
        return value

    def groups(self) -> dict:
        return self._once("groups", lambda: parse_groups(self.call("get_node_list", self.session)))

    def ports(self) -> dict:
        def fetch():
            try:
                return parse_portmap(self.call("get_port_map", self.session.session_auth_hash))
            except Exception as e:  # noqa: BLE001
                log.warning("No port list, using the usual ports: %s", e)
                return dict(FALLBACK_PORTS)
        return self._once("ports", fetch)

    def profile(self) -> dict:
        return self._once("profile", lambda: parse_ovpn(decode_profile(
            self.call("get_openvpn_profile", self.session.session_auth_hash))))

    def openvpn_login(self):
        return self._once("login", lambda: self.call("get_openvpn_credentials", self.session.session_auth_hash))

    def ikev2_login(self):
        return self._once("ikev2", lambda: self.call("get_ikev2_credentials", self.session.session_auth_hash))

    def group_for(self, dc) -> Group:
        groups = self.groups()
        if dc.id in groups:
            return groups[dc.id]
        names = set(dc.tunnel_hostnames)
        for group in groups.values():
            if names & {n.hostname for n in group.nodes}:
                return group
        raise ProtocolError("The server list has no details for this location.")

    def tunnel(self, protocol: str, dc, node_index: int = 0) -> Tunnel:
        if protocol == "proxy":
            return self._proxy(dc, node_index)
        group = self.group_for(dc)
        node = group.nodes[node_index % len(group.nodes)]
        if protocol == "ikev2":
            login = self.ikev2_login()
            return IkeTunnel(node.hostname, login.username, login.password)
        ip_index, port = self.ports()[protocol]
        ip = node.ips[ip_index]
        if protocol == "wireguard":
            return self._wireguard(group, node, ip, port)
        user = self.openvpn_login()
        if protocol in ("udp", "tcp"):
            return Tunnel(openvpn_endpoint(self.profile(), ip, port, protocol, user.username, user.password,
                                           group.x509), server_ip=ip)
        profile = self.profile()
        relay = Relay(protocol, ip, port, node.hostname)
        return Tunnel(openvpn_endpoint(profile, "127.0.0.1", relay.port, "tcp", user.username, user.password,
                                       group.x509), relay=relay, server_ip=ip)

    def _proxy(self, dc, node_index: int) -> Tunnel:
        names = dc.tunnel_hostnames
        host = names[node_index % len(names)]
        ip = resolve_one(host)
        if not ip:
            raise ProtocolError(f"Could not look up {host}.")
        mode = netfix.mode_order(names, *self.net_mode)[0]
        return Tunnel({"type": "http", "server": ip, "server_port": 443,
                       "username": self.creds.username, "password": self.creds.password,
                       "tls": {"enabled": True, "server_name": host, **netfix.TLS_OPTIONS[mode]},
                       "connect_timeout": "8s"}, endpoint=False, carries_udp=False, server_ip=ip)

    def _wireguard(self, group: Group, node: Node, ip: str, port: int) -> Tunnel:
        if not group.wg_pubkey:
            raise ProtocolError("This location has no WireGuard key.")
        keys = self.keys.get(self.session.username)
        token = self.session.session_auth_hash
        setup = self._once("wg", lambda: self.call("wg_init", token, keys["public"], keys["device"]))
        config = setup.get("config") or {}
        ranges = config.get("HashedCIDR") or []
        if not ranges:
            raise ProtocolError("The server sent no WireGuard address.")
        self.call("wg_connect", token, keys["public"], node.hostname, keys["device"])
        allowed = [a.strip() for a in str(config.get("AllowedIPs") or "").split(",") if a.strip() and ":" not in a]
        return Tunnel(wireguard_endpoint(keys["private"], wg_address(ranges[0], keys["public"]), ip, port,
                                         group.wg_pubkey, config.get("PresharedKey") or "", allowed),
                      server_ip=ip)
