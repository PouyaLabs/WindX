/// sing-box config for Android: the same rules as config_builder.py.
library;

import 'netfix.dart';
import 'protocols.dart';

const tunV4 = '172.19.0.1';
const tunV6 = 'fdfe:dcba:9876::1';
const fakeIpRange = '198.18.0.0/15';
const probePort = 20808;
/// Where Iran's filtering DNS sends blocked names. Refused, so apps look the name up again.
const poisonRanges = ['10.10.34.0/24', '2001:4188:2:600:10:10:34:0/120'];
const proxyTag = 'proxy';
const _alwaysRealDns = ['msftncsi.com', 'msftconnecttest.com'];

typedef ResolvedHost = ({String hostname, String address});

String parentDomain(String host) {
  final labels = host.split('.').where((l) => l.isNotEmpty).toList();
  return labels.length > 2 ? labels.sublist(labels.length - 2).join('.') : labels.join('.');
}

/// For the protocol test: each local listener goes through its own tunnel. No VPN.
Map<String, Object> buildTestConfig(List<(Tunnel, int)> tunnels) {
  final endpoints = <Map<String, Object>>[], outbounds = <Map<String, Object>>[];
  final inbounds = <Map<String, Object>>[], servers = <Map<String, Object>>[];
  final rules = <Map<String, Object>>[];
  for (var i = 0; i < tunnels.length; i++) {
    final (tunnel, port) = tunnels[i];
    final tag = 't-$i', listen = 'in-$i';
    (tunnel.endpoint ? endpoints : outbounds).add({...tunnel.config, 'tag': tag});
    inbounds.add({'type': 'mixed', 'tag': listen, 'listen': '127.0.0.1', 'listen_port': port});
    if (tunnel.endpoint) {
      // names are looked up through the same tunnel
      servers.add({'type': 'https', 'tag': 'dns-$i', 'server': '1.1.1.1', 'detour': tag});
      rules.add({'inbound': [listen], 'action': 'resolve', 'server': 'dns-$i', 'strategy': 'ipv4_only'});
    }
    rules.add({'inbound': [listen], 'action': 'route', 'outbound': tag});
  }
  servers.add({'type': 'local', 'tag': 'dns-local'});
  outbounds.add({'type': 'direct', 'tag': 'direct'});
  return {
    'log': {'level': 'warn', 'timestamp': true},
    'dns': {'servers': servers, 'final': 'dns-local'},
    'inbounds': inbounds,
    'endpoints': endpoints,
    'outbounds': outbounds,
    'route': {'rules': rules, 'auto_detect_interface': true, 'default_domain_resolver': 'dns-local'},
  };
}

/// [ownPackage] is left outside the VPN, so this app's API calls go direct.
Map<String, Object> buildConfig(
    List<ResolvedHost> hosts, String username, String password, String ownPackage,
    [String mode = 'plain', Tunnel? tunnel]) {
  if (hosts.isEmpty && tunnel == null) throw ArgumentError('At least one proxy host is required.');
  final outbounds = <Map<String, Object>>[];
  final members = <String>[];
  if (tunnel != null) hosts = const [];
  if (tunnel != null && !tunnel.endpoint) outbounds.add({...tunnel.config, 'tag': proxyTag});
  for (var i = 0; i < hosts.length; i++) {
    final tag = hosts.length == 1 ? proxyTag : 'ws-${i + 1}';
    members.add(tag);
    outbounds.add({
      'type': 'http',
      'tag': tag,
      'server': hosts[i].address,
      'server_port': 443,
      'username': username,
      'password': password,
      'tls': <String, Object>{'enabled': true, 'server_name': hosts[i].hostname, ...tlsOptions[mode]!},
      'connect_timeout': '8s',
    });
  }
  if (hosts.length > 1) {
    outbounds.add({
      'type': 'urltest',
      'tag': proxyTag,
      'outbounds': members,
      'url': 'https://www.gstatic.com/generate_204',
      'interval': '3m',
      // on a mobile network, switching hosts often does more harm than a slower one
      'tolerance': 500,
      'interrupt_exist_connections': false,
    });
  }
  outbounds.add({'type': 'direct', 'tag': 'direct'});

  final realDns = {for (final h in hosts) parentDomain(h.hostname), ..._alwaysRealDns}.toList()
    ..sort();

  final rules = <Map<String, Object>>[
    {'action': 'sniff'},
    {'protocol': 'dns', 'action': 'hijack-dns'},
    {'port': 53, 'action': 'hijack-dns'},
    // a tunnel needs addresses, not names
    if (tunnel != null && tunnel.endpoint)
      {'action': 'resolve', 'server': 'dns-remote', 'strategy': 'ipv4_only'},
    {'inbound': ['probe-in'], 'action': 'route', 'outbound': proxyTag},
    // Android's automatic Private DNS probes the tunnel on 853; refuse so it uses port 53
    {'ip_is_private': true, 'port': 853, 'action': 'reject'},
    {'ip_cidr': poisonRanges, 'action': 'reject'},
    {'ip_is_private': true, 'action': 'route', 'outbound': 'direct'},
    // HTTPS proxies carry TCP only: refuse UDP so nothing leaks
    // no_drop: otherwise after 50 refusals sing-box drops silently and QUIC apps stall
    if (tunnel == null || !tunnel.carriesUdp) {'network': 'udp', 'action': 'reject', 'no_drop': true},
  ];

  return {
    'log': {'level': 'info', 'timestamp': true},
    'dns': {
      'servers': [
        {'type': 'https', 'tag': 'dns-remote', 'server': '1.1.1.1', 'detour': proxyTag},
        {'type': 'fakeip', 'tag': 'dns-fake', 'inet4_range': fakeIpRange},
      ],
      'rules': [
        {'query_type': ['AAAA'], 'action': 'predefined', 'rcode': 'NOERROR'},
        {'domain_suffix': realDns, 'action': 'route', 'server': 'dns-remote'},
        {'query_type': ['A'], 'action': 'route', 'server': 'dns-fake', 'rewrite_ttl': 60},
      ],
      'final': 'dns-remote',
      'strategy': 'ipv4_only',
    },
    'inbounds': [
      {
        'type': 'tun',
        'tag': 'tun-in',
        'address': ['$tunV4/30', '$tunV6/126'],
        'mtu': 9000,
        'auto_route': true,
        'strict_route': true,
        // Not 'system' or 'mixed': this app is excluded from its own VPN, so TCP replies from a
        // system-stack listener would never get back into the tunnel. gVisor stays in userspace.
        'stack': 'gvisor',
        'exclude_package': [ownPackage],
      },
      {'type': 'mixed', 'tag': 'probe-in', 'listen': '127.0.0.1', 'listen_port': probePort},
    ],
    'outbounds': outbounds,
    if (tunnel != null && tunnel.endpoint)
      'endpoints': [
        {...tunnel.config, 'tag': proxyTag}
      ],
    'route': {
      'rules': rules,
      'final': proxyTag,
      'auto_detect_interface': true,
      'default_domain_resolver': 'dns-remote',
    },
    // apps keep fake addresses across reconnects, so the engine has to remember them
    'experimental': {
      'cache_file': {'enabled': true, 'path': 'cache.db', 'store_fakeip': true},
    },
  };
}