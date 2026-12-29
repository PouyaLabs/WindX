library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'config_builder.dart';
import 'netfix.dart';

final _known = <String, String>{};

Future<String?> _resolve(String host) async {
  final ip = await lookup(host);
  if (ip != null) _known[host] = ip;
  return ip ?? _known[host];
}

Future<List<ResolvedHost>> resolveHosts(List<String> names) async {
  final ips = await Future.wait(names.map(_resolve));
  final out = <ResolvedHost>[
    for (var i = 0; i < names.length; i++)
      if (ips[i] != null) (hostname: names[i], address: ips[i]!)
  ];
  if (out.isEmpty) throw const SocketException('Could not look up any server for this location.');
  return out;
}

/// TCP-connect time in ms to the best of the first two hosts. It doesn't depend on the server
/// name, so filtering can't blank it, and this app is outside the VPN, so it is a real round trip.
Future<int?> latency(List<String> hostnames) async {
  Future<int?> one(String host) async {
    final ip = await _resolve(host);
    if (ip == null) return null;
    try {
      final watch = Stopwatch()..start();
      final socket = await Socket.connect(ip, 443, timeout: const Duration(seconds: 5));
      final ms = watch.elapsedMilliseconds;
      socket.destroy();
      return ms < 1 ? 1 : ms;
    } catch (_) {
      return null;
    }
  }

  final values = (await Future.wait(hostnames.take(2).map(one))).whereType<int>().toList()..sort();
  return values.isEmpty ? null : values.first;
}

/// Whether the phone itself is online (this app is outside the VPN).
Future<bool> hasInternet() async {
  try {
    (await Socket.connect('1.1.1.1', 443, timeout: const Duration(seconds: 4))).destroy();
    return true;
  } catch (_) {
    return false;
  }
}

/// True while Android's own IKEv2 is up: it carries this app's traffic too.
bool systemRoute = false;

/// Asked through the engine's local listener, because this app itself is outside the engine's VPN.
Future<String> publicIp() async {
  final client = HttpClient()..findProxy = (_) => systemRoute ? 'DIRECT' : 'PROXY 127.0.0.1:$probePort';
  try {
    final req = await client.getUrl(Uri.parse('https://api.ipify.org'));
    final res = await req.close().timeout(const Duration(seconds: 10));
    return (await res.transform(utf8.decoder).join()).trim();
  } finally {
    client.close(force: true);
  }
}