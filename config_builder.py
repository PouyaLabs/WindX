"""Builds the sing-box config (sing-box 1.12+ format), modelled on acylicide/access."""
from __future__ import annotations

import sys
from dataclasses import dataclass

from netfix import TLS_OPTIONS
from paths import CACHE_DB

TUN_NAME = "PyAccess"
TUN_V4 = "172.19.0.1"
TUN_V6 = "fdfe:dcba:9876::1"
FAKE_IP_RANGE = "198.18.0.0/15"
PROBE_PORT = 20808
# where Iran's filtering DNS sends blocked names; refused so programs look the name up again
POISON_RANGES = ("10.10.34.0/24", "2001:4188:2:600:10:10:34:0/120")
PROXY_TAG = "proxy"
# Windows' connectivity check needs real DNS answers.
ALWAYS_REAL_DNS = ("msftncsi.com", "msftconnecttest.com")


@dataclass(frozen=True)
class ResolvedHost:
    hostname: str
    address: str


def parent_domain(host: str) -> str:
    labels = host.strip(".").split(".")
    return ".".join(labels[-2:]) if len(labels) > 2 else host.strip(".")


def build_test_config(tunnels: list, log_path: str) -> dict:
    """For the protocol test: [(Tunnel, local port)], each listener going through its own tunnel."""
    endpoints, outbounds, inbounds, servers, rules = [], [], [], [], []
    for i, (tunnel, port) in enumerate(tunnels):
        tag, listen = f"t-{i}", f"in-{i}"
        (endpoints if tunnel.endpoint else outbounds).append({**tunnel.config, "tag": tag})
        inbounds.append({"type": "mixed", "tag": listen, "listen": "127.0.0.1", "listen_port": port})
        if tunnel.endpoint:  # names are looked up through the same tunnel
            servers.append({"type": "https", "tag": f"dns-{i}", "server": "1.1.1.1", "detour": tag})
            rules.append({"inbound": [listen], "action": "resolve", "server": f"dns-{i}", "strategy": "ipv4_only"})
        rules.append({"inbound": [listen], "action": "route", "outbound": tag})
    servers.append({"type": "local", "tag": "dns-local"})
    outbounds.append({"type": "direct", "tag": "direct"})
    return {
        "log": {"level": "info", "timestamp": True, "output": log_path},
        "dns": {"servers": servers, "final": "dns-local"},
        "inbounds": inbounds, "endpoints": endpoints, "outbounds": outbounds,
        "route": {"rules": rules, "auto_detect_interface": True, "default_domain_resolver": "dns-local"},
    }


def build_config(hosts: list, username: str, password: str, log_path: str,
                 app_process_names: list, port: int = 443, mode: str = "plain", tunnel=None) -> dict:
    """With [tunnel] (see protocols.py) traffic goes through it instead of the HTTPS proxy hosts."""
    if not hosts and tunnel is None:
        raise ValueError("At least one proxy host is required.")

    outbounds, members = [], []
    for i, h in enumerate(hosts if tunnel is None else []):
        tag = PROXY_TAG if len(hosts) == 1 else f"ws-{i + 1}"
        members.append(tag)
        outbounds.append({
            "type": "http", "tag": tag, "server": h.address, "server_port": port,
            "username": username, "password": password,
            # connect by IP, verify the certificate against the host's name
            "tls": {"enabled": True, "server_name": h.hostname, **TLS_OPTIONS[mode]},
            "connect_timeout": "8s",
        })
    if tunnel is None and len(hosts) > 1:
        # failover between the data center's hosts; nothing here ever falls back to "direct"
        outbounds.append({
            "type": "urltest", "tag": PROXY_TAG, "outbounds": members,
            "url": "https://www.gstatic.com/generate_204", "interval": "3m",
            # on a mobile network, switching hosts often does more harm than a slower one
            "tolerance": 500, "interrupt_exist_connections": False,
        })
    outbounds.append({"type": "direct", "tag": "direct"})

    if tunnel is not None and not tunnel.endpoint:
        outbounds.insert(0, {**tunnel.config, "tag": PROXY_TAG})
    real_dns = sorted({parent_domain(h.hostname) for h in (hosts if tunnel is None else [])} | set(ALWAYS_REAL_DNS))
    dns_rules = [
        {"query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR"},   # IPv4-only answers
        {"domain_suffix": real_dns, "action": "route", "server": "dns-remote"},
        {"query_type": ["A"], "action": "route", "server": "dns-fake", "rewrite_ttl": 60},
    ]

    rules = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"port": 53, "action": "hijack-dns"},
        {"inbound": ["probe-in"], "action": "route", "outbound": PROXY_TAG},
        # this app's own API calls go direct (as in the extension's PAC)
        {"process_name": list(app_process_names), "action": "route", "outbound": "direct"},
        {"ip_cidr": list(POISON_RANGES), "action": "reject"},
        {"ip_is_private": True, "action": "route", "outbound": "direct"},
        # HTTPS proxies carry TCP only: refuse UDP so nothing leaks (QUIC falls back to TCP)
        # no_drop: otherwise after 50 refusals sing-box drops silently and QUIC apps stall
        {"network": "udp", "action": "reject", "no_drop": True},
    ]

    if tunnel is not None:
        if tunnel.carries_udp:
            rules.pop()  # the UDP refusal: these protocols carry UDP too
        if tunnel.endpoint:  # a tunnel needs addresses, not names
            rules.insert(3, {"action": "resolve", "server": "dns-remote", "strategy": "ipv4_only"})

    config = {
        "log": {"level": "info", "timestamp": True, "output": log_path},
        "dns": {
            "servers": [
                {"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": PROXY_TAG},
                {"type": "fakeip", "tag": "dns-fake", "inet4_range": FAKE_IP_RANGE},
            ],
            "rules": dns_rules, "final": "dns-remote", "strategy": "ipv4_only",
        },
        "inbounds": [
            {
                "type": "tun", "tag": "tun-in", "interface_name": TUN_NAME,
                # IPv6 is captured too, so nothing leaks over v6 (DNS only returns A records)
                "address": [f"{TUN_V4}/30", f"{TUN_V6}/126"],
                "mtu": 9000, "auto_route": True, "strict_route": True, "stack": "mixed",
            },
            {"type": "mixed", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": PROBE_PORT},
        ],
        "outbounds": outbounds,
        "route": {
            "rules": rules, "final": PROXY_TAG,
            "auto_detect_interface": True, "find_process": True,
            "default_domain_resolver": "dns-remote",
        },
        "experimental": {"cache_file": {"enabled": True, "path": str(CACHE_DB), "store_fakeip": True}},
    }
    if tunnel is not None:
        if tunnel.endpoint:
            config["endpoints"] = [{**tunnel.config, "tag": PROXY_TAG}]
        if tunnel.relay:  # the app's own connection to this server must never enter the tunnel
            config["inbounds"][0]["route_exclude_address"] = [f"{tunnel.server_ip}/32"]
    if sys.platform == "darwin":
        del config["inbounds"][0]["interface_name"]  # must be utunN
    return config