/// Getting through restrictive networks, mostly mobile carriers: the Dart side of netfix.py.
/// Names are looked up over encrypted DNS, and the first TLS message, where a filter reads the
/// server name, can be split. The engine splits the tunnel's own; the local proxy here does it for
/// this app's API calls.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

const netModes = ['plain', 'record', 'tcp', 'both'];
const netModeLabels = {
  'auto': 'Automatic',
  'plain': 'Off',
  'record': 'Split TLS record',
  'tcp': 'Split TCP packet',
  'both': 'Split both',
};
const tlsOptions = <String, Map<String, Object>>{
  'plain': {},
  'record': {'record_fragment': true},
  'tcp': {'fragment': true},
  'both': {'fragment': true, 'record_fragment': true},
};
const _doh = [
  'https://1.1.1.1/dns-query',
  'https://8.8.8.8/resolve',
  'https://9.9.9.9:5053/dns-query',
];

void Function(String line)? netLog;

/// Filtering DNS typically answers with a private address such as 10.10.34.34.
bool usableIp(String ip) {
  final p = ip.split('.').map(int.tryParse).toList();
  if (p.length != 4 || p.contains(null)) return false;
  final a = p[0]!, b = p[1]!;
  return !(a == 0 ||
      a == 10 ||
      a == 127 ||
      a >= 224 ||
      (a == 100 && b >= 64 && b < 128) ||
      (a == 169 && b == 254) ||
      (a == 172 && b >= 16 && b < 32) ||
      (a == 192 && b == 168));
}

Future<String?> _askDoh(String server, String host) async {
  final client = HttpClient()
    ..findProxy = ((_) => 'DIRECT')
    ..connectionTimeout = const Duration(seconds: 4);
  try {
    final req = await client.getUrl(Uri.parse('$server?name=$host&type=A'));
    req.headers.set(HttpHeaders.acceptHeader, 'application/dns-json');
    final res = await req.close().timeout(const Duration(seconds: 4));
    final doc = jsonDecode(await res.transform(utf8.decoder).join()) as Map<String, dynamic>;
    for (final a in (doc['Answer'] as List?) ?? const []) {
      if (a is Map && a['type'] == 1 && usableIp('${a['data']}')) return '${a['data']}';
    }
    return null;
  } finally {
    client.close(force: true);
  }
}

final _cache = <String, (String, DateTime)>{};
DateTime? _dohBlocked; // no resolver answered at this time, so don't wait for them again soon

/// Encrypted DNS first; the system resolver only if none answers.
Future<String?> lookup(String host) async {
  if (InternetAddress.tryParse(host) != null) return host; // already an address
  final known = _cache[host];
  if (known != null && DateTime.now().difference(known.$2).inMinutes < 10) return known.$1;

  String? ip;
  final blocked = _dohBlocked;
  if (blocked == null || DateTime.now().difference(blocked).inMinutes >= 2) {
    final first = Completer<String?>();
    var left = _doh.length, failed = 0;
    void answer(String? found) {
      if (!first.isCompleted && (found != null || --left == 0)) first.complete(found);
    }

    for (final server in _doh) {
      _askDoh(server, host).then(answer, onError: (_) {
        if (++failed == _doh.length) _dohBlocked = DateTime.now();
        answer(null);
      });
    }
    ip = await first.future;
    if (ip != null) _dohBlocked = null;
  }
  if (ip == null) {
    netLog?.call('encrypted DNS did not answer for $host');
    try {
      final found = await InternetAddress.lookup(host, type: InternetAddressType.IPv4)
          .timeout(const Duration(seconds: 5));
      final system = found.first.address;
      if (usableIp(system)) {
        ip = system;
      } else {
        netLog?.call('the network gave a false address for $host: $system');
      }
    } catch (_) {
      // the caller falls back to the last known address
    }
  }
  if (ip != null) _cache[host] = (ip, DateTime.now());
  return ip;
}

int _find(Uint8List data, List<int> what) {
  outer:
  for (var i = 0; i + what.length <= data.length; i++) {
    for (var j = 0; j < what.length; j++) {
      if (data[i + j] != what[j]) continue outer;
    }
    return i;
  }
  return -1;
}

/// The pieces to send, in order. The cut goes through the middle of the server name.
List<Uint8List> splitHello(Uint8List data, String host, String mode) {
  if (mode == 'plain' || data.length < 10 || data[0] != 0x16) return [data];
  final name = ascii.encode(host);
  final at = _find(data, name);
  var cut = at > 5 ? at + name.length ~/ 2 : data.length ~/ 2;
  if (mode == 'tcp') return [data.sublist(0, cut), data.sublist(cut)];
  final length = (data[3] << 8) | data[4];
  final body = data.sublist(5, 5 + length), rest = data.sublist(5 + length);
  cut -= 5;
  if (cut <= 0 || cut >= body.length) cut = body.length ~/ 2;
  Uint8List record(Uint8List part) => Uint8List.fromList(
      [...data.sublist(0, 3), part.length >> 8, part.length & 0xff, ...part]);
  final a = record(body.sublist(0, cut)), b = record(body.sublist(cut));
  if (mode == 'record') {
    return [Uint8List.fromList([...a, ...b, ...rest])];
  }
  return [a, Uint8List.fromList([...b, ...rest])];
}

Future<void> _serve(Socket client, String mode) async {
  Socket? upstream;
  final input = StreamIterator<Uint8List>(client);
  final buffer = <int>[];
  Future<bool> fill(bool Function() enough) async {
    while (!enough()) {
      if (buffer.length > 16384 || !await input.moveNext()) return false;
      buffer.addAll(input.current);
    }
    return true;
  }

  try {
    client.done.ignore();
    var end = -1;
    if (!await fill(() => (end = _find(Uint8List.fromList(buffer), const [13, 10, 13, 10])) >= 0)) {
      return;
    }
    final words = latin1.decode(buffer.sublist(0, end)).split(' ');
    if (words.length < 2 || words[0] != 'CONNECT') return;
    final target = words[1].split(':');
    final host = target[0];
    final ip = await lookup(host);
    if (ip == null) return;
    upstream = await Socket.connect(ip, int.parse(target[1]), timeout: const Duration(seconds: 10));
    upstream.done.ignore();
    upstream.setOption(SocketOption.tcpNoDelay, true);
    buffer.removeRange(0, end + 4);
    client.add(ascii.encode('HTTP/1.1 200 Connection established\r\n\r\n'));
    await client.flush();
    if (!await fill(() => buffer.length >= 5 && buffer.length >= 5 + ((buffer[3] << 8) | buffer[4]))) {
      return;
    }
    var first = true;
    for (final piece in splitHello(Uint8List.fromList(buffer), host, mode)) {
      if (!first) await Future<void>.delayed(const Duration(milliseconds: 50));
      first = false;
      upstream.add(piece);
      await upstream.flush();
    }
    upstream.listen(client.add, onDone: client.destroy, onError: (_) => client.destroy());
    while (await input.moveNext()) {
      upstream.add(input.current);
    }
  } catch (_) {
    // the caller sees the connection fail
  } finally {
    client.destroy();
    upstream?.destroy();
  }
}

final _ports = <String, Future<int>>{};

Future<int> fragmentPort(String mode) => _ports[mode] ??= () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((client) => _serve(client, mode));
      return server.port;
    }();