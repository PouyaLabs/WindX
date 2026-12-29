/// The VPN protocols: the Dart side of protocols.py.
///
/// Server details, port list, OpenVPN profile and WireGuard registration follow the requests of
/// Windscribe's open-source apps. IKEv2 is not here: sing-box has no IKEv2.
library;

import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';

import 'net.dart';
import 'netfix.dart';
import 'relay.dart';
import 'windscribe_api.dart';
import 'x25519.dart';

const protocols = ['proxy', 'wireguard', 'udp', 'tcp', 'stealth', 'wstunnel', 'ikev2'];
const protocolLabels = {
  'proxy': 'HTTPS proxy',
  'wireguard': 'WireGuard',
  'udp': 'OpenVPN UDP',
  'tcp': 'OpenVPN TCP',
  'stealth': 'Stealth',
  'wstunnel': 'WStunnel',
  'ikev2': 'IKEv2',
};
const _headings = {
  'wireguard': 'WireGuard',
  'udp': 'UDP',
  'tcp': 'TCP',
  'stealth': 'Stealth',
  'wstunnel': 'WStunnel',
};
// used only when the port list can't be fetched: which of a node's addresses, and the port
const fallbackPorts = {
  'wireguard': (0, 443),
  'udp': (1, 443),
  'tcp': (1, 443),
  'stealth': (2, 443),
  'wstunnel': (2, 443),
};

class ProtocolError implements Exception {
  ProtocolError(this.message);
  final String message;
  @override
  String toString() => message;
}

typedef Node = ({String hostname, List<String> ips, int weight});
typedef Group = ({int id, String wgPubkey, String x509, List<Node> nodes});

/// A sing-box endpoint or outbound (without its "tag").
/// What Android's own IKEv2 needs; the engine has no part in it.
typedef IkeLogin = ({String host, String user, String password});

class Tunnel {
  Tunnel(this.config, {this.endpoint = true, this.carriesUdp = true, this.relay, this.ike});
  final IkeLogin? ike;
  final Map<String, Object> config;
  final bool endpoint, carriesUdp;
  final Relay? relay;
  void close() => relay?.close();
}

int _int(Object? v, [int or = 0]) => v is num ? v.toInt() : (int.tryParse('$v') ?? or);

/// The mobile server list: group id -> group.
Map<int, Group> parseGroups(Object? data) {
  final out = <int, Group>{};
  for (final loc in data is List ? data : const []) {
    for (final g in (loc is Map ? loc['groups'] as List? : null) ?? const []) {
      if (g is! Map) continue;
      final nodes = <Node>[];
      for (final n in (g['nodes'] ?? g['hosts'] ?? const []) as List) {
        if (n is! Map || n['hostname'] == null || n['ip'] == null) continue;
        final ip = '${n['ip']}';
        nodes.add((
          hostname: '${n['hostname']}',
          ips: [ip, '${n['ip2'] ?? ip}', '${n['ip3'] ?? ip}'],
          weight: _int(n['weight'], 1),
        ));
      }
      if (nodes.isEmpty) continue;
      nodes.sort((a, b) => b.weight.compareTo(a.weight));
      final id = _int(g['id']);
      out[id] = (
        id: id,
        wgPubkey: '${g['wg_pubkey'] ?? ''}',
        x509: '${g['ovpn_x509'] ?? ''}',
        nodes: nodes,
      );
    }
  }
  return out;
}

/// protocol -> (address index, port).
Map<String, (int, int)> parsePortmap(Object? data) {
  final out = <String, (int, int)>{...fallbackPorts};
  final items = (data is Map ? data['portmap'] as List? : null) ?? const [];
  for (final entry in _headings.entries) {
    for (final item in items) {
      if (item is! Map || item['heading'] != entry.value) continue;
      final ports = [
        for (final p in (item['ports'] as List?) ?? const [])
          if (int.tryParse('$p') != null) int.parse('$p')
      ];
      if (ports.isEmpty) continue;
      final index = switch (item['use']) { 'ip2' => 1, 'ip3' => 2, _ => 0 };
      out[entry.key] = (index, ports.contains(443) ? 443 : ports.first);
    }
  }
  return out;
}

/// ServerConfigs answers with the OpenVPN profile in base64.
String decodeProfile(String text) {
  try {
    final decoded = utf8.decode(base64.decode(base64.normalize(text.replaceAll(RegExp(r'\s'), ''))));
    if (decoded.contains('<ca>')) return decoded;
  } on FormatException {
    // already plain text
  }
  if (!text.contains('<ca>')) {
    throw ProtocolError('The OpenVPN profile from the server has no certificate.');
  }
  return text;
}

/// The parts of an OpenVPN profile that sing-box needs.
Map<String, Object> parseOvpn(String text) {
  final blockPattern = RegExp(r'<([a-z0-9-]+)>\s*([\s\S]*?)\s*</\1>');
  final blocks = {
    for (final m in blockPattern.allMatches(text))
      m[1]!: [for (final line in const LineSplitter().convert(m[2]!.trim())) line.trim()]
  };
  final words = <String, List<String>>{};
  for (final line in const LineSplitter().convert(text.replaceAll(blockPattern, ''))) {
    final parts = line.trim().split(RegExp(r'\s+'));
    if (parts.first.isEmpty || parts.first.startsWith('#') || parts.first.startsWith(';')) continue;
    words[parts.first] = parts.sublist(1);
  }
  String first(String name) {
    final value = words[name];
    return value == null || value.isEmpty ? '' : value.first;
  }

  final ca = blocks['ca'];
  if (ca == null) throw ProtocolError('The OpenVPN profile has no certificate.');
  final tls = <String, Object>{'certificate': ca};
  for (final (block, kind) in const [
    ('tls-crypt-v2', 'tls_crypt_v2'),
    ('tls-crypt', 'tls_crypt'),
    ('tls-auth', 'tls_auth'),
  ]) {
    final key = blocks[block];
    if (key == null) continue;
    final direction = first('key-direction');
    tls['control_wrap'] = <String, Object>{
      'type': kind,
      'key': [for (final line in key) if (!line.startsWith('#')) line],
      if (kind == 'tls_auth' && (direction == '0' || direction == '1'))
        'direction': direction == '0' ? 'server' : 'client',
    };
    break;
  }

  final ciphers = ['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305'];
  var listed = first('data-ciphers');
  if (listed.isEmpty) listed = first('ncp-ciphers');
  var single = first('data-ciphers-fallback');
  if (single.isEmpty) single = first('cipher');
  for (final c in [...listed.split(':'), single]) {
    if (c.isNotEmpty && !ciphers.contains(c.toUpperCase())) ciphers.add(c.toUpperCase());
  }
  return {
    'tls': tls,
    'data_ciphers': ciphers,
    if (single.isNotEmpty) 'data_ciphers_fallback': single.toUpperCase(),
    if (first('auth').isNotEmpty) 'auth': first('auth').toUpperCase(),
    if (words.containsKey('comp-lzo')) ...{
      'compression_lzo': first('comp-lzo').isEmpty ? 'adaptive' : first('comp-lzo'),
      'allow_compression': 'asym',
    } else if (first('compress').isNotEmpty) ...{
      'compression': first('compress'),
      'allow_compression': 'asym',
    },
  };
}

Map<String, Object> openvpnEndpoint(Map<String, Object> profile, String server, int port,
        String network, String user, String password, String x509) =>
    {
      'type': 'openvpn-client',
      'server': server,
      'server_port': port,
      'network': network,
      'username': user,
      'password': password,
      ...profile,
      'tls': <String, Object>{
        ...profile['tls'] as Map<String, Object>,
        if (x509.isNotEmpty) ...{'server_name': x509, 'server_name_type': 'name'},
      },
      'route_no_pull': true,
      'ping_interval': '10s',
      'ping_restart': '60s',
    };

/// The address this key gets inside the server's range (as the official app computes it).
String wgAddress(String cidr, String publicKeyText) {
  final parts = cidr.split('/');
  final bits = int.parse(parts[1]);
  int number(List<int> b) => (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3];
  final base = number([for (final x in parts[0].split('.')) int.parse(x)]);
  final hostMask = bits == 0 ? 0xffffffff : (1 << (32 - bits)) - 1;
  final digest = sha256.convert(base64.decode(publicKeyText)).bytes;
  final n = (base & (0xffffffff ^ hostMask)) | (number(digest) & hostMask);
  return [24, 16, 8, 0].map((s) => (n >> s) & 0xff).join('.');
}

Map<String, Object> wireguardEndpoint(String privateKey, String address, String server, int port,
        String peerKey, String preshared, List<String> allowed) =>
    {
      'type': 'wireguard',
      'system': false,
      'mtu': 1280,
      'address': ['$address/32'],
      'private_key': privateKey,
      'peers': [
        <String, Object>{
          'address': server,
          'port': port,
          'public_key': peerKey,
          'allowed_ips': allowed.isEmpty ? ['0.0.0.0/0'] : allowed,
          'persistent_keepalive_interval': 25,
          if (preshared.isNotEmpty) 'pre_shared_key': preshared,
        }
      ],
    };

/// A new WireGuard key and device id, in the form that is saved.
Map<String, String> newWgKeys() {
  final private = newPrivateKey();
  final random = Random.secure();
  return {
    'private': base64.encode(private),
    'public': base64.encode(publicKey(private)),
    'device': [for (var i = 0; i < 16; i++) random.nextInt(256).toRadixString(16).padLeft(2, '0')].join(),
  };
}

/// Everything needed to build a tunnel for one account. Fetched once, then reused.
class Provider {
  Provider(this.api, this.session, this.creds, this.wgKeys, {this.netMode = 'auto', this.lastMode = 'plain'});

  /// Runs an API call (directly, or through the tunnel if that is the only way).
  final Future<Object?> Function(Future<Object?> Function(WindscribeApi api)) api;
  final Session session;
  final ProxyCreds creds;
  final Future<Map<String, String>> Function(String user) wgKeys;
  final String netMode, lastMode;
  final _memo = <String, Future<Object?>>{};

  Future<T> _once<T>(String key, Future<T> Function() make) async =>
      await (_memo[key] ??= make()) as T;

  Future<Map<int, Group>> _groups() =>
      _once('groups', () async => parseGroups(await api((a) => a.getNodeList(session))));

  Future<Map<String, (int, int)>> _ports() => _once('ports', () async {
        try {
          return parsePortmap(await api((a) => a.getPortMap(session.hash)));
        } catch (e) {
          netLog?.call('no port list, using the usual ports: $e');
          return <String, (int, int)>{...fallbackPorts};
        }
      });

  Future<Map<String, Object>> _profile() => _once('profile',
      () async => parseOvpn(decodeProfile('${await api((a) => a.getOpenVpnProfile(session.hash))}')));

  Future<ProxyCreds> _login() => _once(
      'login', () async => (await api((a) => a.getOpenVpnCredentials(session.hash))) as ProxyCreds);

  Future<Group> _groupFor(DataCenter dc) async {
    final groups = await _groups();
    final direct = groups[dc.id];
    if (direct != null) return direct;
    final names = dc.tunnelHostnames.toSet();
    for (final g in groups.values) {
      if (g.nodes.any((n) => names.contains(n.hostname))) return g;
    }
    throw ProtocolError('The server list has no details for this location.');
  }

  Future<Tunnel> tunnel(String protocol, DataCenter dc, [int node = 0]) async {
    if (protocol == 'proxy') return _proxy(dc, node);
    final group = await _groupFor(dc);
    final chosen = group.nodes[node % group.nodes.length];
    if (protocol == 'ikev2') {
      final login = await _once(
          'ikev2', () async => (await api((a) => a.getIkev2Credentials(session.hash))) as ProxyCreds);
      return Tunnel(const {}, ike: (host: chosen.hostname, user: login.username, password: login.password));
    }
    final (index, port) = (await _ports())[protocol]!;
    final ip = chosen.ips[index];
    if (protocol == 'wireguard') return _wireguard(group, chosen, ip, port);
    final login = await _login();
    final profile = await _profile();
    Tunnel openvpn(String server, int serverPort, String network, [Relay? relay]) => Tunnel(
        openvpnEndpoint(profile, server, serverPort, network, login.username, login.password, group.x509),
        relay: relay);
    if (protocol == 'udp' || protocol == 'tcp') return openvpn(ip, port, protocol);
    final relay = await Relay.start(protocol, ip, port, chosen.hostname);
    return openvpn('127.0.0.1', relay.port, 'tcp', relay);
  }

  Future<Tunnel> _proxy(DataCenter dc, int node) async {
    final names = dc.tunnelHostnames;
    final host = names[node % names.length];
    final ip = (await resolveHosts([host])).first.address;
    var mode = netMode == 'auto' ? lastMode : netMode;
    if (netMode == 'auto') {
      for (final m in [lastMode, ...netModes.where((m) => m != lastMode)]) {
        final splitter = await Splitter.start(ip, 443, host, m);
        try {
          (await splitter.secure(host, verify: true)).destroy();
          mode = m;
          break;
        } catch (_) {
          // filtered in this mode
        } finally {
          splitter.close();
        }
      }
    }
    return Tunnel({
      'type': 'http',
      'server': ip,
      'server_port': 443,
      'username': creds.username,
      'password': creds.password,
      'tls': <String, Object>{'enabled': true, 'server_name': host, ...tlsOptions[mode]!},
      'connect_timeout': '8s',
    }, endpoint: false, carriesUdp: false);
  }

  Future<Tunnel> _wireguard(Group group, Node node, String ip, int port) async {
    if (group.wgPubkey.isEmpty) throw ProtocolError('This location has no WireGuard key.');
    final keys = await wgKeys(session.username);
    final public = keys['public']!, device = keys['device']!;
    final setup = await _once('wg', () => api((a) => a.wgInit(session.hash, public, device)));
    final config = setup is Map && setup['config'] is Map ? setup['config'] as Map : const {};
    final ranges = (config['HashedCIDR'] as List?) ?? const [];
    if (ranges.isEmpty) throw ProtocolError('The server sent no WireGuard address.');
    await api((a) => a.wgConnect(session.hash, public, node.hostname, device));
    final allowed = [
      for (final a in '${config['AllowedIPs'] ?? ''}'.split(','))
        if (a.trim().isNotEmpty && !a.contains(':')) a.trim()
    ];
    return Tunnel(wireguardEndpoint(keys['private']!, wgAddress('${ranges.first}', public), ip, port,
        group.wgPubkey, '${config['PresharedKey'] ?? ''}', allowed));
  }
}
