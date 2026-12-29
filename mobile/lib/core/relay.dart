/// Stealth and WStunnel: the Dart side of relay.py.
///
/// A listener on the phone takes the engine's OpenVPN (TCP) connection and passes the bytes to the
/// server inside TLS, or inside a WebSocket. The outer certificate is not checked: OpenVPN inside
/// verifies the server itself, so the outer layer only disguises it.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'netfix.dart';

const wsPath = '/tcp/127.0.0.1/1194';
final _random = Random.secure();

/// One masked WebSocket frame (clients must mask).
Uint8List wsFrame(List<int> data, [int opcode = 2]) {
  final n = data.length;
  final head = <int>[
    0x80 | opcode,
    if (n < 126) 0x80 | n,
    if (n >= 126 && n < 65536) ...[0x80 | 126, n >> 8, n & 0xff],
    if (n >= 65536) ...[0x80 | 127, 0, 0, 0, 0, (n >> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff],
  ];
  final mask = List<int>.generate(4, (_) => _random.nextInt(256));
  final out = Uint8List(head.length + 4 + n)
    ..setAll(0, head)
    ..setAll(head.length, mask);
  final at = head.length + 4;
  for (var i = 0; i < n; i++) {
    out[at + i] = data[i] ^ mask[i & 3];
  }
  return out;
}

/// Takes the complete frames out of [buffer].
List<(int, Uint8List)> wsParse(List<int> buffer) {
  final frames = <(int, Uint8List)>[];
  while (buffer.length >= 2) {
    final opcode = buffer[0] & 0x0f, masked = buffer[1] & 0x80 != 0;
    var length = buffer[1] & 0x7f, at = 2;
    if (length == 126) {
      if (buffer.length < 4) break;
      length = (buffer[2] << 8) | buffer[3];
      at = 4;
    } else if (length == 127) {
      if (buffer.length < 10) break;
      length = 0;
      for (var i = 2; i < 10; i++) {
        length = (length << 8) | buffer[i];
      }
      at = 10;
    }
    final mask = masked && buffer.length >= at + 4 ? buffer.sublist(at, at + 4) : const <int>[];
    if (masked) at += 4;
    if (buffer.length < at + length) break;
    final payload = Uint8List.fromList(buffer.sublist(at, at + length));
    if (masked) {
      for (var i = 0; i < payload.length; i++) {
        payload[i] ^= mask[i & 3];
      }
    }
    frames.add((opcode, payload));
    buffer.removeRange(0, at + length);
  }
  return frames;
}

/// A local port that leads to [ip]:[port], with the first TLS message split.
class Splitter {
  Splitter._(this._server);
  final ServerSocket _server;
  int get port => _server.port;

  static Future<Splitter> start(String ip, int port, String sni, [String mode = 'both']) async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((local) async {
      Socket? remote;
      try {
        local.done.ignore();
        final out = await Socket.connect(ip, port, timeout: const Duration(seconds: 10));
        remote = out;
        out.done.ignore();
        out.listen(local.add, onDone: local.destroy, onError: (_) => local.destroy());
        var first = true;
        await for (final data in local) {
          if (!first) {
            out.add(data);
            continue;
          }
          first = false;
          var sent = 0;
          for (final piece in splitHello(data, sni, mode)) {
            if (sent++ > 0) await Future<void>.delayed(const Duration(milliseconds: 50));
            out.add(piece);
            await out.flush();
          }
        }
      } catch (_) {
        // the other side sees the connection fail
      } finally {
        local.destroy();
        remote?.destroy();
      }
    });
    return Splitter._(server);
  }

  /// TLS to the server through this splitter.
  Future<SecureSocket> secure(String sni, {bool verify = false}) async {
    final plain = await Socket.connect(InternetAddress.loopbackIPv4, port);
    try {
      return await SecureSocket.secure(plain, host: sni, onBadCertificate: verify ? null : (_) => true)
          .timeout(const Duration(seconds: 12));
    } catch (_) {
      plain.destroy();
      rethrow;
    }
  }

  void close() => _server.close();
}

class Relay {
  Relay._(this._websocket, this._sni, this._splitter, this._server);
  final bool _websocket;
  final String _sni;
  final Splitter _splitter;
  final ServerSocket _server;
  final _open = <Socket>{};
  int get port => _server.port;

  /// [kind] is 'stealth' or 'wstunnel'.
  static Future<Relay> start(String kind, String ip, int port, String sni) async {
    final splitter = await Splitter.start(ip, port, sni);
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final relay = Relay._(kind == 'wstunnel', sni, splitter, server);
    server.listen(relay._serve);
    return relay;
  }

  Future<void> _serve(Socket local) async {
    _open.add(local);
    local.done.ignore();
    SecureSocket? remote;
    void end() {
      local.destroy();
      remote?.destroy();
      _open.remove(local);
      _open.remove(remote);
    }

    try {
      final out = await _splitter.secure(_sni);
      remote = out;
      _open.add(out);
      out.done.ignore();
      var ready = !_websocket;
      final waiting = <List<int>>[]; // from the engine, until the WebSocket is open
      final incoming = <int>[];
      local.listen((data) => ready ? out.add(_websocket ? wsFrame(data) : data) : waiting.add(data),
          onDone: end, onError: (_) => end());
      if (_websocket) {
        final key = base64.encode(List<int>.generate(16, (_) => _random.nextInt(256)));
        out.add(ascii.encode('GET $wsPath HTTP/1.1\r\nHost: $_sni\r\nUpgrade: websocket\r\n'
            'Connection: Upgrade\r\nSec-WebSocket-Key: $key\r\nSec-WebSocket-Version: 13\r\n\r\n'));
      }
      out.listen((data) {
        if (!_websocket) return local.add(data);
        incoming.addAll(data);
        if (!ready) {
          final text = latin1.decode(incoming);
          final head = text.indexOf('\r\n\r\n');
          if (head < 0) return;
          if (!text.startsWith('HTTP/1.1 101')) return end();
          incoming.removeRange(0, head + 4);
          ready = true;
          for (final chunk in waiting) {
            out.add(wsFrame(chunk));
          }
          waiting.clear();
        }
        for (final (opcode, payload) in wsParse(incoming)) {
          if (opcode == 8) return end();
          if (opcode == 9) {
            out.add(wsFrame(payload, 10));
          } else if (opcode <= 2) {
            local.add(payload);
          }
        }
      }, onDone: end, onError: (_) => end());
    } catch (e) {
      netLog?.call('relay: $e');
      end();
    }
  }

  void close() {
    _server.close();
    _splitter.close();
    for (final s in _open.toList()) {
      s.destroy();
    }
    _open.clear();
  }
}
