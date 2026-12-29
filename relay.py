"""Stealth and WStunnel: OpenVPN (TCP) carried inside TLS, or inside a WebSocket.

A listener on this computer takes the engine's OpenVPN connection and passes the bytes to the
server inside the outer layer, as Windscribe's wstunnel helper does. The outer certificate is not
checked: OpenVPN inside verifies the server itself, so the outer layer only disguises it.
"""
from __future__ import annotations

import base64
import logging
import os
import select
import socket
import ssl
import struct
import threading

import netfix

log = logging.getLogger("relay")

WS_PATH = "/tcp/127.0.0.1/1194"
CHUNK = 16384


def ws_frame(data: bytes, opcode: int = 2) -> bytes:
    """One masked WebSocket frame (clients must mask)."""
    n = len(data)
    if n < 126:
        head = struct.pack(">BB", 0x80 | opcode, 0x80 | n)
    elif n < 65536:
        head = struct.pack(">BBH", 0x80 | opcode, 0x80 | 126, n)
    else:
        head = struct.pack(">BBQ", 0x80 | opcode, 0x80 | 127, n)
    mask = os.urandom(4)
    pad = (mask * (n // 4 + 1))[:n]
    body = (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(n, "big") if n else b""
    return head + mask + body


def ws_parse(buffer: bytearray) -> list:
    """Takes the complete frames out of the buffer: [(opcode, payload)]."""
    frames = []
    while len(buffer) >= 2:
        opcode, length, at = buffer[0] & 0x0F, buffer[1] & 0x7F, 2
        masked = buffer[1] & 0x80
        if length == 126:
            if len(buffer) < 4:
                break
            length, at = struct.unpack(">H", buffer[2:4])[0], 4
        elif length == 127:
            if len(buffer) < 10:
                break
            length, at = struct.unpack(">Q", buffer[2:10])[0], 10
        mask = bytes(buffer[at:at + 4]) if masked else b""
        at += len(mask)
        if len(buffer) < at + length:
            break
        payload = bytes(buffer[at:at + length])
        if mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        frames.append((opcode, payload))
        del buffer[:at + length]
    return frames


class Relay:
    def __init__(self, kind: str, ip: str, port: int, sni: str, split: str = "both"):
        self.kind, self.ip, self.remote_port, self.sni, self.split = kind, ip, port, sni, split
        self._server = socket.create_server(("127.0.0.1", 0))
        self.port = self._server.getsockname()[1]
        self._open: list = []
        self._closed = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self._closed:
            try:
                client, _ = self._server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _connect(self):
        """TLS to the server, with the first message split as for the other connections."""
        netfix.sni_of[self.ip] = self.sni
        raw = socket.create_connection(("127.0.0.1", netfix.proxy_port(self.split)), timeout=12)
        self._open.append(raw)
        raw.sendall(f"CONNECT {self.ip}:{self.remote_port} HTTP/1.1\r\n\r\n".encode())
        if b" 200 " not in raw.recv(128):
            raise ConnectionError("server unreachable")
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        return context.wrap_socket(raw, server_hostname=self.sni)

    def _upgrade(self, remote) -> bytearray:
        key = base64.b64encode(os.urandom(16)).decode()
        remote.sendall((f"GET {WS_PATH} HTTP/1.1\r\nHost: {self.sni}\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = remote.recv(4096)
            if not chunk or len(head) > 16384:
                raise ConnectionError("no WebSocket answer")
            head += chunk
        header, _, rest = head.partition(b"\r\n\r\n")
        if header.split(b" ", 2)[1:2] != [b"101"]:
            raise ConnectionError("WebSocket refused: " + header.split(b"\r\n")[0].decode(errors="replace"))
        return bytearray(rest)

    def _serve(self, client) -> None:
        self._open.append(client)
        remote = None
        ws = self.kind == "wstunnel"
        try:
            remote = self._connect()
            self._open.append(remote)
            incoming = self._upgrade(remote) if ws else bytearray()
            remote.settimeout(30)
            client.settimeout(30)
            while not self._closed:
                for opcode, payload in ws_parse(incoming) if ws else []:
                    if opcode == 8:
                        return
                    if opcode == 9:
                        remote.sendall(ws_frame(payload, 10))
                    elif opcode in (0, 1, 2):
                        client.sendall(payload)
                ready = [remote] if remote.pending() else select.select([client, remote], [], [], 1.0)[0]
                if remote in ready:
                    data = remote.recv(CHUNK)
                    if not data:
                        return
                    if ws:
                        incoming += data
                    else:
                        client.sendall(data)
                if client in ready:
                    data = client.recv(CHUNK)
                    if not data:
                        return
                    remote.sendall(ws_frame(data) if ws else data)
        except (OSError, ValueError, ConnectionError) as e:
            if not self._closed:
                log.info("%s relay to %s: %s", self.kind, self.ip, e)
        finally:
            client.close()
            if remote:
                remote.close()

    def close(self) -> None:
        self._closed = True
        for s in [self._server, *self._open]:
            try:
                s.close()
            except OSError:
                pass
        self._open.clear()
