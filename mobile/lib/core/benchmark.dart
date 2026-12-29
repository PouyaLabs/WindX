/// Measures every protocol on the best servers with real requests to YouTube (benchmark.py).
///
/// The engine runs in proxy-only mode here: local listeners, no VPN, nothing else goes through it.
library;

import 'dart:async';
import 'dart:io';

import 'config_builder.dart';
import 'protocols.dart';
import 'windscribe_api.dart';

const testServers = 4;
const _pingUrl = 'https://www.youtube.com/generate_204';
const _pageUrl = 'https://www.youtube.com/';
const _userAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
    '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const _connectTime = Duration(seconds: 15);
const _pageTime = Duration(seconds: 6);
const _pageBytes = 1500000;

class Cancelled implements Exception {}

class NothingWorks implements Exception {
  @override
  String toString() => 'No protocol got through on this network.';
}

class Sample {
  Sample(this.server);
  final String server;
  double speed = 0; // bytes per second; 0 = failed
  int? ping;
  String error = '';
}

class Result {
  Result(this.protocol, this.samples);
  final String protocol;
  final List<Sample> samples;

  int get working => samples.where((s) => s.speed > 0).length;

  /// Average over all the servers, so failing on one counts against the protocol.
  double get speed =>
      samples.isEmpty ? 0 : samples.fold<double>(0, (sum, s) => sum + s.speed) / samples.length;

  int get ping {
    final values = [for (final s in samples) if (s.ping != null) s.ping!]..sort();
    return values.isEmpty ? 1 << 30 : values[values.length ~/ 2];
  }
}

String bestOf(List<Result> results) {
  final usable = results.where((r) => r.working > 0).toList()
    ..sort((a, b) {
      final bySpeed = b.speed.compareTo(a.speed);
      return bySpeed != 0 ? bySpeed : a.ping.compareTo(b.ping);
    });
  if (usable.isEmpty) throw NothingWorks();
  return usable.first.protocol;
}

List<String> report(List<Result> results) => [
      for (final r in results) ...[
        '${protocolLabels[r.protocol]}: ${r.working}/${r.samples.length} servers, '
            '${(r.speed / 1024).round()} KB/s',
        for (final s in r.samples)
          '  ${s.server}: ${s.speed > 0 ? '${(s.speed / 1024).round()} KB/s, ${s.ping} ms' : s.error}',
      ]
    ];

HttpClient _client(int port) => HttpClient()
  ..findProxy = ((_) => port == 0 ? 'DIRECT' : 'PROXY 127.0.0.1:$port') // 0: IKEv2 carries it
  ..connectionTimeout = const Duration(seconds: 6)
  ..autoUncompress = false
  ..userAgent = _userAgent;

/// Fetches [url] through the listener on [port]; with [limit], reads the body and counts it.
Future<int> _get(int port, String url, {int limit = 0}) async {
  final client = _client(port);
  try {
    final request = await client.getUrl(Uri.parse(url)).timeout(const Duration(seconds: 6));
    request.headers.set(HttpHeaders.acceptEncodingHeader, 'identity');
    request.headers.set(HttpHeaders.acceptLanguageHeader, 'en');
    final response = await request.close().timeout(const Duration(seconds: 8));
    var total = 0;
    if (limit > 0) {
      final watch = Stopwatch()..start();
      await for (final chunk in response.timeout(const Duration(seconds: 6))) {
        total += chunk.length;
        if (total >= limit || watch.elapsed >= _pageTime) break;
      }
    }
    return total;
  } finally {
    client.close(force: true);
  }
}

/// Waits for the tunnel to carry a request; then returns the time of one in ms.
Future<int> _firstReply(int port, bool Function() cancelled) async {
  final total = Stopwatch()..start();
  while (true) {
    if (cancelled()) throw Cancelled();
    try {
      await _get(port, _pingUrl);
      break;
    } catch (_) {
      if (total.elapsed > _connectTime) rethrow;
      await Future<void>.delayed(const Duration(milliseconds: 500));
    }
  }
  final watch = Stopwatch()..start();
  await _get(port, _pingUrl);
  return watch.elapsedMilliseconds < 1 ? 1 : watch.elapsedMilliseconds;
}

Future<double> _pageSpeed(int port) async {
  final watch = Stopwatch()..start();
  final size = await _get(port, _pageUrl, limit: _pageBytes);
  if (size < 2000) throw const HttpException('YouTube sent almost nothing');
  final seconds = watch.elapsedMicroseconds / 1e6;
  return size / (seconds < 0.05 ? 0.05 : seconds);
}

Future<List<int>> _freePorts(int n) async {
  final sockets = [
    for (var i = 0; i < n; i++) await ServerSocket.bind(InternetAddress.loopbackIPv4, 0)
  ];
  final ports = [for (final s in sockets) s.port];
  for (final s in sockets) {
    await s.close();
  }
  return ports;
}

String _why(Object e) {
  final text = '$e';
  return text.length > 160 ? text.substring(0, 160) : text;
}

/// [start] and [stop] run the engine with a given configuration. [progress] gets (0..1, text).
Future<List<Result>> runTest({
  required Provider provider,
  required List<(String, DataCenter)> servers,
  required Future<void> Function(Map<String, Object> config) start,
  required Future<void> Function() stop,
  required void Function(double done, String text) progress,
  required bool Function() cancelled,
  Future<void> Function(IkeLogin login)? startIke, // null: this phone has no IKEv2
}) async {
  final chosen = servers.take(testServers).toList();
  final results = <Result>[];
  final wanted = [for (final p in protocols) if (p != 'ikev2' || startIke != null) p];
  for (var n = 0; n < wanted.length; n++) {
    final protocol = wanted[n], label = protocolLabels[protocol]!;
    progress(n / wanted.length, '$label: connecting');
    final result = Result(protocol, [for (final (name, _) in chosen) Sample(name)]);
    results.add(result);
    final tunnels = <int, Tunnel>{};
    try {
      for (var i = 0; i < chosen.length; i++) {
        if (cancelled()) throw Cancelled();
        try {
          tunnels[i] = await provider.tunnel(protocol, chosen[i].$2);
        } catch (e) {
          result.samples[i].error = _why(e);
        }
      }
      if (tunnels.isEmpty) continue;
      if (protocol == 'ikev2') {
        // Android's own VPN carries the whole phone: one server at a time, asked directly
        for (final MapEntry(key: i, value: tunnel) in tunnels.entries) {
          if (cancelled()) throw Cancelled();
          final sample = result.samples[i];
          progress(n / wanted.length, '$label · ${sample.server}');
          try {
            await startIke!(tunnel.ike!);
            final ping = await _firstReply(0, cancelled);
            sample
              ..speed = await _pageSpeed(0)
              ..ping = ping;
          } on Cancelled {
            rethrow;
          } catch (e) {
            sample.error = _why(e);
          } finally {
            await stop();
          }
        }
        continue;
      }
      final indexes = tunnels.keys.toList();
      final ports = Map.fromIterables(indexes, await _freePorts(indexes.length));
      try {
        await start(buildTestConfig([for (final i in indexes) (tunnels[i]!, ports[i]!)]));
        // connect to all servers at once, then time the downloads one at a time
        final pings = await Future.wait([
          for (final i in indexes)
            _firstReply(ports[i]!, cancelled).then<int?>((v) => v).catchError((Object e) {
              result.samples[i].error = 'did not connect: ${_why(e)}';
              return null;
            })
        ]);
        for (var k = 0; k < indexes.length; k++) {
          if (cancelled()) throw Cancelled();
          final i = indexes[k];
          if (pings[k] == null) continue;
          progress(n / wanted.length, '$label · ${result.samples[i].server}');
          try {
            result.samples[i]
              ..speed = await _pageSpeed(ports[i]!)
              ..ping = pings[k];
          } catch (e) {
            result.samples[i].error = 'download failed: ${_why(e)}';
          }
        }
      } catch (e) {
        if (e is Cancelled) rethrow;
        for (final i in indexes) {
          if (result.samples[i].error.isEmpty) result.samples[i].error = _why(e);
        }
      } finally {
        await stop();
      }
    } finally {
      for (final t in tunnels.values) {
        t.close();
      }
    }
  }
  if (cancelled()) throw Cancelled();
  progress(1, 'Done');
  return results;
}
