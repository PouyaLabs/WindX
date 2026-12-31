#!/usr/bin/env python3
"""WindBro Android changes. Run from anywhere; edits mobile/ next to this file."""
import re
from pathlib import Path
M = Path(__file__).resolve().parent / "mobile"
def sub(f, old, new):
    p = M / f; s = p.read_text(encoding="utf-8")
    assert old in s, f"{f}: not found: {old[:60]}"
    p.write_text(s.replace(old, new, 1), encoding="utf-8")
def cut(f, start, end, new=""):
    p = M / f; s = p.read_text(encoding="utf-8")
    a = s.index(start); b = s.index(end, a)
    p.write_text(s[:a] + new + s[b:], encoding="utf-8")

A = "lib/core/accounts.dart"
sub(A, "int warnMb = 500;", "Map<String, dynamic> opts = {};")
sub(A, "warnMb = (j['warnMb'] as num?)?.toInt() ?? 500;", "opts = (j['opts'] as Map<String, dynamic>?) ?? {};")
sub(A, "'warnMb': warnMb,", "'opts': opts,")

C = "lib/controller.dart"
sub(C, "int get threshold => store.warnMb * mb;", "int get threshold => 500 * mb; // only sets how often data is polled")
sub(C, "  final _warned = <String>{};\n", "")
sub(C, "  void Function(String text)? onLowData;\n", "")
sub(C, "_updates = Timer.periodic(const Duration(hours: 6), (_) => checkUpdate());", """if (store.opts['auto'] == true) {
      Timer(const Duration(seconds: 2), () {
        if (link == Link.idle) toggle();
      });
    }""")
sub(C, "      await _checkQuota(account);\n", "")
cut(C, "  Future<void> _checkQuota", "  Future<void> checkAll", """  Future<void> setOpt(String key, Object value) async {
    store.opts[key] = value;
    await saveAccounts();
  }

  Future<void> refreshServers() async {
    final a = current;
    if (a == null) return;
    try {
      await _apply(a, await _open(a));
      notifyListeners();
      _say(offline ? 'Server list could not be updated.' : 'Server list updated.');
    } catch (e) {
      _say('$e');
    }
  }

""")
sub(C, "engine.start(server.dc.tunnelHostnames, creds, mode)", "engine.start(server.dc.tunnelHostnames, creds, mode, store.opts)")

sub("lib/engine.dart", "String mode) async {\n    final hosts = await resolveHosts(hostnames);\n    final config = buildConfig(hosts, creds.username, creds.password, _package, mode);",
"""String mode, Map<String, dynamic> opts) async {
    var hosts = await resolveHosts(hostnames);
    final pins = <String, String>{};
    if ('${opts['sni'] ?? ''}'.isNotEmpty) {
      for (final h in hosts) {
        pins[h.hostname] = await pinFor(h.hostname);
      }
    }
    final ip = '${opts['ip'] ?? ''}';
    if (ip.isNotEmpty) hosts = [(hostname: hosts.first.hostname, address: ip)];
    final config =
        buildConfig(hosts, creds.username, creds.password, _package, mode, opts, pins);""")
sub("lib/engine.dart", "import 'core/net.dart';", "import 'core/net.dart';\nimport 'core/netfix.dart';")
sub("lib/engine.dart", "  Future<String> abi()", """  Future<List<String>> apps() async =>
      await _native.invokeListMethod<String>('apps') ?? [];
  Future<String> abi()""")

N = "lib/core/netfix.dart"
sub(N, "import 'dart:typed_data';", "import 'dart:typed_data';\n\nimport 'package:crypto/crypto.dart';")
with open(M / N, "a", encoding="utf-8") as f: f.write(r"""

final _pins = <String, String>{};

/// SHA-256 of the server's public key, taken from a normally verified handshake, so a custom
/// SNI never means accepting an unknown certificate.
Future<String> pinFor(String host) async {
  final known = _pins[host];
  if (known != null) return known;
  final port = await fragmentPort('both');
  final client = HttpClient()
    ..findProxy = ((_) => 'PROXY 127.0.0.1:$port')
    ..connectionTimeout = const Duration(seconds: 10);
  try {
    final req = await client.getUrl(Uri.parse('https://$host/'));
    req.followRedirects = false;
    final res = await req.close().timeout(const Duration(seconds: 10));
    final d = res.certificate!.der;
    (int, int) tlv(int p) {
      var len = d[p + 1], body = p + 2;
      if (len & 0x80 != 0) {
        final n = len & 0x7f;
        len = 0;
        for (var i = 0; i < n; i++) {
          len = (len << 8) | d[body++];
        }
      }
      return (body, body + len);
    }

    var p = tlv(tlv(0).$1).$1;
    if (d[p] == 0xa0) p = tlv(p).$2;
    for (var i = 0; i < 5; i++) {
      p = tlv(p).$2;
    }
    return _pins[host] = base64.encode(sha256.convert(d.sublist(p, tlv(p).$2)).bytes);
  } finally {
    client.close(force: true);
  }
}
""")

B = "lib/core/config_builder.dart"
sub(B, "import 'netfix.dart';", "import 'dart:io';\n\nimport 'netfix.dart';")
sub(B, "[String mode = 'plain']) {", """[String mode = 'plain',
    Map<String, dynamic> opts = const {},
    Map<String, String> pins = const {}]) {
  String opt(String k) => '${opts[k] ?? ''}'.trim();
  final include = opts['include'] == true;
  final apps = [for (final a in (opts['apps'] as List?) ?? const []) '$a']..remove(ownPackage);
  final ips = <String>[], domains = <String>[];
  for (final raw in (opts['entries'] as List?) ?? const []) {
    var e = '$raw'.trim();
    if (e.contains('://')) e = Uri.tryParse(e)?.host ?? '';
    final ip = InternetAddress.tryParse(e.split('/').first);
    if (ip != null) {
      ips.add(e.contains('/') ? e : '$e/${ip.type == InternetAddressType.IPv4 ? 32 : 128}');
    } else if (e.isNotEmpty) {
      domains.add(e.split('/').first);
    }
  }
  if (opts['iran'] == true) {
    ips.addAll([for (final x in (opts['iranList'] as List?) ?? const []) '$x']);
    domains.add('.ir');
  }
  final match = <String, Object>{
    if (ips.isNotEmpty) 'ip_cidr': ips,
    if (domains.isNotEmpty) 'domain_suffix': domains,
  };
  final dnsText = opt('dns').isEmpty ? 'https://1.1.1.1/dns-query' : opt('dns');
  final dns = Uri.parse(dnsText.contains('://') ? dnsText : 'tcp://$dnsText');
  final dnsByName = InternetAddress.tryParse(dns.host) == null;
  // IP rules need real addresses, so fake ones are used only when there are none
  final fake = ips.isEmpty;
  Map<String, Object> udpReject([Map<String, Object> extra = const {}]) =>
      {...extra, 'network': 'udp', 'action': 'reject', 'no_drop': true};""")
sub(B, "'tls': <String, Object>{'enabled': true, 'server_name': hosts[i].hostname, ...tlsOptions[mode]!},",
"""'tls': <String, Object>{
        'enabled': true,
        'server_name': opt('sni').isEmpty ? hosts[i].hostname : opt('sni'),
        if (opt('sni').isNotEmpty)
          'certificate_public_key_sha256': [pins[hosts[i].hostname]!],
        if (opt('fp').isNotEmpty) 'utls': {'enabled': true, 'fingerprint': opt('fp')},
        if (opt('delay').isNotEmpty) 'fragment_fallback_delay': '${opt('delay')}ms',
        ...tlsOptions[mode]!,
      },""")
sub(B, "{'type': 'https', 'tag': 'dns-remote', 'server': '1.1.1.1', 'detour': proxyTag},", """{
          'type': ['https', 'tls', 'tcp'].contains(dns.scheme) ? dns.scheme : 'tcp',
          'tag': 'dns-remote',
          'server': dns.host,
          if (dns.hasPort) 'server_port': dns.port,
          if (dns.scheme == 'https' && dns.path.isNotEmpty) 'path': dns.path,
          if (dnsByName) 'domain_resolver': 'dns-boot',
          'detour': proxyTag
        },
        if (dnsByName)
          {'type': 'https', 'tag': 'dns-boot', 'server': '1.1.1.1', 'detour': proxyTag},""")
sub(B, "{'query_type': ['A'], 'action': 'route', 'server': 'dns-fake', 'rewrite_ttl': 60},",
"if (fake) {'query_type': ['A'], 'action': 'route', 'server': 'dns-fake', 'rewrite_ttl': 60},")
sub(B, "'exclude_package': [ownPackage],", """if (include && apps.isNotEmpty) 'include_package': apps
        else 'exclude_package': [ownPackage, if (!include) ...apps],""")
cut(B, "        // HTTPS proxies carry TCP only", "      'auto_detect_interface'", """        // HTTPS proxies carry TCP only
        if (match.isNotEmpty && !include) {...match, 'action': 'route', 'outbound': 'direct'},
        if (match.isNotEmpty && include) udpReject(match),
        if (match.isNotEmpty && include) {...match, 'action': 'route', 'outbound': proxyTag},
        if (!include || match.isEmpty) udpReject(),
      ],
      'final': include && match.isNotEmpty ? 'direct' : proxyTag,
""")

S = "lib/ui/settings_page.dart"
cut(S, "          Panel(\n            padding: 4,\n            child: ListTile(\n              leading: const Icon(Icons.notifications_active_rounded)",
"          Panel(\n            padding: 4,\n            child: ListTile(\n              leading: const Icon(Icons.article_rounded)", """          Panel(
            padding: 4,
            child: SwitchListTile(
              secondary: const Icon(Icons.play_circle_outline_rounded),
              title: const Text('Connect when the app opens'),
              value: app.store.opts['auto'] == true,
              onChanged: (v) => app.setOpt('auto', v),
            ),
          ),
          for (final (title, icon, page) in [
            ('Connection', Icons.tune_rounded, ConnectionPage(app: app) as Widget),
            ('Split tunnel', Icons.call_split_rounded, SplitPage(app: app)),
          ])
            Panel(
              padding: 4,
              child: ListTile(
                leading: Icon(icon),
                title: Text(title),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => Navigator.push(
                    context, MaterialPageRoute<void>(builder: (_) => page)),
              ),
            ),
""")
cut(S, "          Panel(\n            padding: 4,\n            child: ListTile(\n              leading: const Icon(Icons.shield_outlined)",
"          Panel(\n            padding: 4,\n            child: ListTile(\n              leading: const Icon(Icons.system_update_rounded)")
sub(S, "import '../core/netfix.dart';", "import 'extra_pages.dart';")

H = "lib/ui/shell.dart"
sub(H, "  @override\n  void initState() {\n    super.initState();\n    widget.app.onLowData = _lowData;\n  }\n", "")
cut(H, "  @override\n  void dispose()", "  void _go(int tab)")
cut(H, "  void _lowData(", "  @override\n  Widget build")

V = "lib/ui/servers_page.dart"
sub(V, "tooltip: 'Measure ping again',", "tooltip: 'Measure ping again',")
sub(V, "appBar: AppBar(title: const Text('Servers'), actions: [", """appBar: AppBar(title: const Text('Servers'), actions: [
        IconButton(
            tooltip: 'Update server list',
            icon: const Icon(Icons.refresh_rounded),
            onPressed: app.refreshServers),""")
sub(V, "        for (final country in countries) _country(country),", """        if (q.isEmpty)
          for (final e in app.usable.entries)
            for (final d in e.value)
              if (_favs.contains(d.id))
                Panel(
                  padding: 0,
                  child: ListTile(
                    title: Text('${e.key}, ${d.displayName}'),
                    trailing: _star(d.id),
                    onTap: () => _pick((country: e.key, dc: d)),
                  ),
                ),
        for (final country in countries) _country(country),""")
sub(V, "trailing: PingBadge(ms: app.pings[d.id], known: app.pings.containsKey(d.id)),", """trailing: Row(mainAxisSize: MainAxisSize.min, children: [
                PingBadge(ms: app.pings[d.id], known: app.pings.containsKey(d.id)),
                _star(d.id),
              ]),""")
sub(V, "  Widget _country(String country) {", """  List<dynamic> get _favs => (app.store.opts['favs'] as List?) ?? const [];

  Widget _star(int id) => IconButton(
      icon: Icon(_favs.contains(id) ? Icons.star_rounded : Icons.star_border_rounded),
      onPressed: () => app.setOpt('favs',
          _favs.contains(id) ? [..._favs.where((x) => x != id)] : [..._favs, id]));

  Widget _country(String country) {""")

(M / "lib/ui/extra_pages.dart").write_text(r"""import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';

import '../controller.dart';
import '../core/net.dart';
import '../core/netfix.dart';

const _iranUrl = 'https://country-ip-blocks.hackinggate.com/IR_IPv4.txt';

Widget _field(AppController app, String key, String label) => Padding(
    padding: const EdgeInsets.only(bottom: 12),
    child: TextFormField(
        initialValue: '${app.store.opts[key] ?? ''}',
        decoration: InputDecoration(labelText: label),
        onChanged: (v) => app.setOpt(key, v.trim())));

Widget _choice(String label, String value, Map<String, String> items, void Function(String) set) =>
    ListTile(
        title: Text(label),
        trailing: DropdownButton<String>(
            value: value,
            items: [
              for (final e in items.entries) DropdownMenuItem(value: e.key, child: Text(e.value))
            ],
            onChanged: (v) => set(v!)));

class ConnectionPage extends StatefulWidget {
  const ConnectionPage({super.key, required this.app});
  final AppController app;
  @override
  State<ConnectionPage> createState() => _ConnectionState();
}

class _ConnectionState extends State<ConnectionPage> {
  String _report = '';
  AppController get app => widget.app;

  Future<void> _test() async {
    setState(() => _report = 'Testing…\n');
    Future<bool> step(String name, String fix, Future<bool> Function() run) async {
      var ok = false;
      try {
        ok = await run().timeout(const Duration(seconds: 15));
      } catch (_) {}
      if (mounted) setState(() => _report += '${ok ? '✅' : '❌'} $name${ok ? '' : ': $fix'}\n');
      return ok;
    }

    final server = app.selected;
    if (server == null) {
      setState(() => _report = 'Choose a server first.');
      return;
    }
    final host = server.dc.tunnelHostnames.first;
    var ip = '${app.store.opts['ip'] ?? ''}';
    if (!await step('Phone internet', 'check Wi-Fi or mobile data', hasInternet)) return;
    if (ip.isEmpty &&
        !await step('DNS', 'set a clean IP', () async => (ip = await lookup(host) ?? '') != '')) {
      return;
    }
    if (!await step('Server address', 'try another server or IP', () async {
      (await Socket.connect(ip, 443, timeout: const Duration(seconds: 8))).destroy();
      return true;
    })) return;
    await step('TLS', 'change Anti-filtering or server', () async => (await pinFor(host)) != '');
    await step('Data left', 'use another account', () async => (app.left ?? 1) > 0);
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
      listenable: app,
      builder: (context, _) => Scaffold(
            appBar: AppBar(title: const Text('Connection')),
            body: ListView(padding: const EdgeInsets.all(16), children: [
              _choice('Anti-filtering', app.store.netMode, netModeLabels, app.setNetMode),
              _choice(
                  'TLS fingerprint',
                  '${app.store.opts['fp'] ?? ''}',
                  const {'': 'Default', 'chrome': 'Chrome', 'firefox': 'Firefox', 'randomized': 'Random'},
                  (v) => app.setOpt('fp', v)),
              _field(app, 'sni', 'Custom SNI (empty = normal)'),
              _field(app, 'dns', 'DNS: https://…, tls://… or IP'),
              _field(app, 'ip', 'Clean server IP (empty = automatic)'),
              _field(app, 'delay', 'Split fallback delay (ms)'),
              const Text('Changes apply the next time you connect.'),
              const SizedBox(height: 12),
              FilledButton(onPressed: _test, child: const Text('Network test')),
              Text(_report),
            ]),
          ));
}

class SplitPage extends StatefulWidget {
  const SplitPage({super.key, required this.app});
  final AppController app;
  @override
  State<SplitPage> createState() => _SplitState();
}

class _SplitState extends State<SplitPage> {
  final _input = TextEditingController();
  AppController get app => widget.app;
  List<String> _list(String k) => [for (final x in (app.store.opts[k] as List?) ?? const []) '$x'];

  Future<void> _loadIran() async {
    final client = HttpClient();
    try {
      final res = await (await client.getUrl(Uri.parse(_iranUrl))).close();
      if (res.statusCode != 200) throw Exception('HTTP ${res.statusCode}');
      final text = await res.transform(utf8.decoder).join().timeout(const Duration(seconds: 30));
      final list = [
        for (final l in const LineSplitter().convert(text))
          if (RegExp(r'^\d+\.\d+\.\d+\.\d+/\d+$').hasMatch(l.trim())) l.trim()
      ];
      if (list.isEmpty) throw Exception('empty list');
      await app.setOpt('iranList', list);
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$e')));
      }
    } finally {
      client.close(force: true);
    }
  }

  Future<void> _pickApps() async {
    final all = await app.engine.apps()..sort();
    if (!mounted) return;
    final chosen = _list('apps').toSet();
    await showDialog<void>(
        context: context,
        builder: (_) => StatefulBuilder(
            builder: (context, set) => Dialog(
                    child: ListView(children: [
                  for (final row in all)
                    CheckboxListTile(
                        title: Text(row.split('|').first),
                        value: chosen.contains(row.split('|').last),
                        onChanged: (v) => set(() => v!
                            ? chosen.add(row.split('|').last)
                            : chosen.remove(row.split('|').last))),
                ]))));
    await app.setOpt('apps', chosen.toList());
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
      listenable: app,
      builder: (context, _) => Scaffold(
            appBar: AppBar(title: const Text('Split tunnel')),
            body: ListView(padding: const EdgeInsets.all(16), children: [
              _choice(
                  'Selected items',
                  app.store.opts['include'] == true ? 'in' : 'out',
                  const {'out': 'Bypass VPN', 'in': 'Only these use VPN'},
                  (v) => app.setOpt('include', v == 'in')),
              ListTile(
                  title: Text('Apps (${_list('apps').length})'),
                  trailing: const Icon(Icons.chevron_right_rounded),
                  onTap: _pickApps),
              SwitchListTile(
                  title: const Text('Iran IP list and .ir sites'),
                  subtitle: Text('${_list('iranList').length} ranges'),
                  value: app.store.opts['iran'] == true,
                  onChanged: (v) async {
                    await app.setOpt('iran', v);
                    if (v && _list('iranList').isEmpty) await _loadIran();
                  }),
              TextButton(onPressed: _loadIran, child: const Text('Update Iran list')),
              TextField(
                  controller: _input,
                  decoration: InputDecoration(
                      labelText: 'IP, range or website',
                      suffixIcon: IconButton(
                          icon: const Icon(Icons.add_rounded),
                          onPressed: () {
                            final v = _input.text.trim();
                            if (v.isEmpty) return;
                            app.setOpt('entries', [..._list('entries'), v]);
                            _input.clear();
                          }))),
              for (final e in _list('entries'))
                ListTile(
                    title: Text(e),
                    trailing: IconButton(
                        icon: const Icon(Icons.close_rounded),
                        onPressed: () =>
                            app.setOpt('entries', _list('entries')..remove(e)))),
            ]),
          ));
}
""", encoding="utf-8")

sub("tool/MainActivity.kt", '"abi" -> ', '''"apps" -> result.success(
                        packageManager.queryIntentActivities(
                            Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
                            .map { it.loadLabel(packageManager).toString().replace("|", " ") +
                                "|" + it.activityInfo.packageName }
                            .distinct())
                    "abi" -> ''')
with open(M / "tool/patch_android.py", "a", encoding="utf-8") as f:
    f.write('''
sub(manifest, r"<application", '<queries><intent><action android:name="android.intent.action.MAIN"/>'
    '<category android:name="android.intent.category.LAUNCHER"/></intent></queries>\\n    <application')
''')
# --- random split, rotation, slowness check, WireGuard (Pro) ---
sub(N, "const netModes = ['plain', 'record', 'tcp', 'both'];", "const netModes = ['plain', 'record', 'tcp', 'both', 'random'];")
sub(N, "  'both': 'Split both',\n};", "  'both': 'Split both',\n  'random': 'Split random',\n};")
sub(N, "  'plain': {},", "  'plain': {},\n  'random': {},")
sub(N, "  if (mode == 'plain' || data.length < 10 || data[0] != 0x16) return [data];", """  if (mode == 'plain' || data.length < 10 || data[0] != 0x16) return [data];
  if (mode == 'random') {
    final r = Random(), out = <Uint8List>[];
    var i = 0;
    while (i < data.length) {
      // small pieces at the start, where the server name is, then the rest
      final end = out.length < 6 ? min(data.length, i + 1 + r.nextInt(60)) : data.length;
      out.add(data.sublist(i, end));
      i = end;
    }
    return out;
  }""")
sub(N, "const Duration(milliseconds: 50)", "Duration(milliseconds: mode == 'random' ? 5 + Random().nextInt(45) : 50)")
sub(N, "import 'dart:typed_data';", "import 'dart:math';\nimport 'dart:typed_data';")

sub("lib/engine.dart", "final config =\n        buildConfig(hosts, creds.username, creds.password, _package, mode, opts, pins);",
"""var config =
        buildConfig(hosts, creds.username, creds.password, _package, mode, {
      ...opts,
      if (mode == 'random') 'splitPort': await fragmentPort('random')
    }, pins);
    if (opts['useWg'] == true) {
      final text = '${opts['wg']}';
      final host = RegExp(r'Endpoint\\s*=\\s*(.+):\\d+').firstMatch(text)!.group(1)!.trim();
      config = withWireGuard(config, opts, await lookup(host) ?? host);
    }""")

sub(B, "  return {", "  final built = {") if False else None
s_ = (M / B).read_text(encoding="utf-8")
if "'detour': 'split'" not in s_:
    sub(B, "      'type': 'http',\n      'tag': tag,", "      'type': 'http',\n      'tag': tag,\n      if (opts['splitPort'] != null) 'detour': 'split',")
    sub(B, "  final outbounds = <Map<String, Object>>[];", """  final outbounds = <Map<String, Object>>[
    if (opts['splitPort'] != null)
      {'type': 'http', 'tag': 'split', 'server': '127.0.0.1', 'server_port': opts['splitPort'] as int}
  ];""")
with open(M / B, "a", encoding="utf-8") as f: f.write(r"""
/// Swaps the HTTPS proxy for the WireGuard tunnel of a pasted .conf, which also carries UDP.
Map<String, Object> withWireGuard(Map<String, Object> config, Map<String, dynamic> opts, String address) {
  final Map<String, dynamic> c =
      jsonDecode(jsonEncode(config)) as Map<String, dynamic>;
  String get(String k) =>
      RegExp('^\\s*$k\\s*=\\s*(.+)\$', multiLine: true).firstMatch('${opts['wg']}')?.group(1)?.trim() ?? '';
  final port = opts['port'] as int? ?? 0;
  (c['outbounds'] as List).removeWhere((o) => ['http', 'urltest', 'selector'].contains(o['type']));
  (c['route']['rules'] as List)
      .removeWhere((r) => r['action'] == 'reject' && r['network'] == 'udp');
  c['endpoints'] = [
    {
      'type': 'wireguard',
      'tag': proxyTag,
      'system': false,
      'mtu': int.tryParse('${opts['mtu'] ?? ''}') ?? 1280,
      'address': get('Address').split(',').map((a) => a.trim()).toList(),
      'private_key': get('PrivateKey'),
      'peers': [
        {
          'address': address,
          'port': port > 0 ? port : int.parse(get('Endpoint').split(':').last),
          'public_key': get('PublicKey'),
          if (get('PresharedKey').isNotEmpty) 'pre_shared_key': get('PresharedKey'),
          'allowed_ips': ['0.0.0.0/0', '::/0'],
          'persistent_keepalive_interval': 25,
        }
      ],
    }
  ];
  return Map<String, Object>.from(c);
}
""")
sub(B, "import 'dart:io';", "import 'dart:convert';\nimport 'dart:io';") if "import 'dart:convert';" not in (M / B).read_text() else None

sub(C, "  int? get left =>", """  bool get wgOn =>
      store.opts['proto'] == 'wg' &&
      session?.isPremium == true &&
      '${store.opts['wg'] ?? ''}'.contains('[Interface]');

  int? get left =>""")
cut(C, "    final modes = store.netMode == 'auto'", "      if (mine != _attempt) return null;\n      try {", """    final o = store.opts;
    final fp = '${o['fp'] ?? ''}';
    final auto = store.netMode == 'auto';
    final tries = <(String, String, int)>{
      if (wgOn)
        for (final port in [o['lastPort'] as int? ?? 0, 0, 443, 80, 53, 123, 1194, 65142])
          ('plain', '', port)
      else if (auto) ...[
        (store.lastMode, o['lastFp'] as String? ?? fp, 0),
        for (final m in netModes) (m, fp, 0),
        ('record', 'chrome', 0),
        ('random', 'chrome', 0),
      ] else
        (store.netMode, fp, 0),
    };
    Object? last;
    for (final (mode, finger, port) in tries) {
      _log(wgOn ? 'WireGuard port: ${port == 0 ? 'from config' : port}'
          : 'anti-filtering: ${netModeLabels[mode]} $finger');
      await engine.start(server.dc.tunnelHostnames, creds, mode,
          {...o, 'fp': finger, 'port': port, 'useWg': wgOn});
""")
sub(C, "        store.lastMode = mode;", """        if (wgOn) {
          o['lastPort'] = port;
        } else {
          store.lastMode = mode;
          o['lastFp'] = finger;
        }""")
sub(C, "      await publicIp();\n      _failedProbes = 0;", """      final watch = Stopwatch()..start();
      await publicIp();
      if (watch.elapsed > const Duration(seconds: 6)) throw Exception('very slow');
      _failedProbes = 0;""")
sub(C, "if ((usable[server.country]?.length ?? 0) < 2) return;", "if (wgOn || (usable[server.country]?.length ?? 0) < 2) return;")

X = "lib/ui/extra_pages.dart"
sub(X, "_choice('Anti-filtering', app.store.netMode, netModeLabels, app.setNetMode),", """ListTile(
                  title: const Text('Protocol'),
                  subtitle: app.session?.isPremium == true ? null : const Text('WireGuard needs Pro'),
                  trailing: DropdownButton<String>(
                      value: app.wgOn || app.store.opts['proto'] == 'wg' ? 'wg' : 'tcp',
                      items: [
                        const DropdownMenuItem(value: 'tcp', child: Text('HTTPS (TCP)')),
                        DropdownMenuItem(
                            value: 'wg',
                            enabled: app.session?.isPremium == true,
                            child: Text('WireGuard (UDP)',
                                style: TextStyle(
                                    color: app.session?.isPremium == true ? null : Colors.grey))),
                      ],
                      onChanged: (v) => app.setOpt('proto', v!))),
              TextFormField(
                  enabled: app.session?.isPremium == true,
                  initialValue: '${app.store.opts['wg'] ?? ''}',
                  minLines: 2,
                  maxLines: 6,
                  decoration: const InputDecoration(labelText: 'Paste WireGuard config (.conf)'),
                  onChanged: (v) => app.setOpt('wg', v)),
              _field(app, 'mtu', 'WireGuard MTU (default 1280)'),
              _choice('Anti-filtering (TCP)', app.store.netMode, netModeLabels, app.setNetMode),""")
sub("lib/engine.dart", "if ('${opts['sni'] ?? ''}'.isNotEmpty) {", "if (opts['useWg'] != true && '${opts['sni'] ?? ''}'.isNotEmpty) {")
# --- separate settings for every Wi-Fi and mobile operator ---
sub("tool/MainActivity.kt", '"apps" -> ', """"network" -> {
                        val fine = android.Manifest.permission.ACCESS_FINE_LOCATION
                        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
                        val wifi = cm.getNetworkCapabilities(cm.activeNetwork)
                            ?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) == true
                        if (wifi) {
                            if (checkSelfPermission(fine) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                                requestPermissions(arrayOf(fine, android.Manifest.permission.ACCESS_COARSE_LOCATION), 7)
                                result.success("")
                            } else {
                                val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as android.net.wifi.WifiManager
                                val ssid = wm.connectionInfo.ssid.trim('"')
                                result.success(if (ssid.contains("unknown ssid")) "" else "Wi-Fi: $ssid")
                            }
                        } else {
                            val tm = getSystemService(Context.TELEPHONY_SERVICE) as android.telephony.TelephonyManager
                            val op = tm.networkOperatorName
                            result.success(if (op.isEmpty()) "" else "Mobile: $op")
                        }
                    }
                    "apps" -> """)
with open(M / "tool/patch_android.py", "a", encoding="utf-8") as f:
    f.write("""
for perm in ('ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION', 'ACCESS_NETWORK_STATE', 'ACCESS_WIFI_STATE'):
    sub(manifest, r"<application", '<uses-permission android:name="android.permission.' + perm + '"/>\\n    <application')
""")
sub("lib/engine.dart", "  Future<List<String>> apps() async =>", """  Future<String> network() async => await _native.invokeMethod<String>('network') ?? '';
  Future<List<String>> apps() async =>""")

sub(C, "  Future<void> refreshServers() async {", """  static const _perNetwork = [
    'sni', 'dns', 'ip', 'fp', 'delay', 'mtu', 'proto', 'wg', 'include', 'apps', 'entries',
    'iran', 'lastFp', 'lastPort'
  ];
  String network = '';

  Map<String, dynamic> get profiles =>
      (store.opts['profiles'] as Map<String, dynamic>?) ?? <String, dynamic>{};

  Map<String, dynamic> _snapshot() => <String, dynamic>{
        for (final k in _perNetwork)
          if (store.opts[k] != null) k: store.opts[k],
        'netMode': store.netMode,
        'lastMode': store.lastMode,
      };

  void _restore(Map<String, dynamic> p) {
    for (final k in _perNetwork) {
      p[k] == null ? store.opts.remove(k) : store.opts[k] = p[k];
    }
    store.netMode = p['netMode'] as String? ?? 'auto';
    store.lastMode = p['lastMode'] as String? ?? 'plain';
  }

  /// Loads this network's own settings, or the general ones if it has none.
  Future<void> useNetwork() async {
    network = await engine.network();
    if (network.isEmpty) return; // name unknown: leave things as they are
    final own = profiles[network] as Map<String, dynamic>?;
    final applied = store.opts['applied'];
    if (own != null) {
      if (applied == null) store.opts['general'] = _snapshot();
      _restore(own);
      store.opts['applied'] = network;
    } else if (applied != null) {
      _restore(store.opts['general'] as Map<String, dynamic>);
      store.opts.remove('applied');
    }
    await saveAccounts();
  }

  Future<void> saveProfile() async {
    if (network.isEmpty) return;
    if (store.opts['applied'] == null) store.opts['general'] = _snapshot();
    store.opts['profiles'] = {...profiles, network: _snapshot()};
    store.opts['applied'] = network;
    await saveAccounts();
  }

  Future<void> dropProfile(String name) async {
    store.opts['profiles'] = {...profiles}..remove(name);
    if (store.opts['applied'] == name) {
      _restore(store.opts['general'] as Map<String, dynamic>);
      store.opts.remove('applied');
    }
    await saveAccounts();
  }

  Future<void> refreshServers() async {""")
# load the right settings before every connection, and remember what worked there
sub(C, "    final o = store.opts;\n", "    await useNetwork();\n    final o = store.opts;\n")
sub(C, "        return ip;\n      } catch (e) {\n        if (mine != _attempt) return null;",
"""        if (profiles.containsKey(network)) await saveProfile();
        return ip;
      } catch (e) {
        if (mine != _attempt) return null;""")
# moving to another network while connected reconnects with its settings
sub(C, "    try {\n      final watch = Stopwatch()..start();", """    final now = await engine.network();
    if (now.isNotEmpty && now != network && (profiles.containsKey(now) || store.opts['applied'] != null)) {
      await _connect(server, creds);
      return;
    }
    try {
      final watch = Stopwatch()..start();""")

sub(X, "  String _report = '';\n  AppController get app => widget.app;", """  String _report = '';
  int _reload = 0; // rebuilds the text fields after other settings are loaded
  AppController get app => widget.app;

  @override
  void initState() {
    super.initState();
    app.useNetwork().then((_) {
      if (mounted) setState(() => _reload++);
    });
  }""")
sub(X, "body: ListView(padding: const EdgeInsets.all(16), children: [\n              ListTile(\n                  title: const Text('Protocol'),",
"""body: ListView(key: ValueKey(_reload), padding: const EdgeInsets.all(16), children: [
              ListTile(
                  title: Text(app.network.isEmpty
                      ? 'Network unknown (allow Location and turn it on for Wi-Fi)'
                      : app.network),
                  subtitle: Text(app.profiles.containsKey(app.network)
                      ? 'Has its own settings'
                      : 'Uses general settings')),
              FilledButton.tonal(
                  onPressed: app.network.isEmpty ? null : app.saveProfile,
                  child: const Text('Save current settings for this network')),
              for (final name in app.profiles.keys)
                ListTile(
                    title: Text(name),
                    trailing: IconButton(
                        icon: const Icon(Icons.delete_outline_rounded),
                        onPressed: () async {
                          await app.dropProfile(name);
                          if (mounted) setState(() => _reload++);
                        })),
              ListTile(
                  title: const Text('Protocol'),""")
# --- changes made on a network with its own settings are kept in them ---
sub(C, "  Future<void> saveProfile() async {", """  void _keepProfile() {
    if (network.isNotEmpty && store.opts['applied'] == network) {
      store.opts['profiles'] = {...profiles, network: _snapshot()};
    }
  }

  Future<void> saveProfile() async {""")
sub(C, "    store.opts[key] = value;\n", "    store.opts[key] = value;\n    _keepProfile();\n")
sub(C, "    store.netMode = mode;\n", "    store.netMode = mode;\n    _keepProfile();\n")
# --- open at once, no WireGuard, no periodic check or server switching ---
sub(C, "      try {\n        await _apply(account, await _open(account));\n      } catch (e) {\n        _say('Could not restore your session: $e');\n      }\n",
"""      try {
        final saved = await _cached(account);
        if (saved == null) {
          await _apply(account, await _open(account));
        } else {
          // show what was saved last time, then refresh without making anyone wait
          offline = true;
          await _apply(account, saved);
          unawaited(() async {
            try {
              final fresh = await _open(account);
              if (store.activeId == account.id) await _apply(account, fresh);
              notifyListeners();
            } catch (e) {
              _log('refresh: $e');
            }
          }());
        }
      } catch (e) {
        _say('Could not restore your session: $e');
      }
""")
cut(C, "  bool get wgOn", "  int? get left =>", "  bool get wgOn => false;\n\n")
sub(C, "Timer.periodic(const Duration(seconds: 45), (_) => _checkHealth());", "Timer.periodic(const Duration(minutes: 1), (_) => _background());")
sub(C, "  Future<void> refreshServers() async {", """  /// Keep-alive and decoy traffic. Neither ever reconnects or changes server.
  Future<void> _background() async {
    if (link != Link.connected) return;
    final choice = '${store.opts['decoy'] ?? '0'}';
    final perHour = int.tryParse(
            choice == 'custom' ? '${store.opts['decoyMb'] ?? ''}' : choice) ?? 0;
    final client = HttpClient()..findProxy = ((_) => 'PROXY 127.0.0.1:$probePort');
    try {
      if (store.opts['keep'] == true) await publicIp();
      if (perHour > 0) {
        final bytes = perHour * mb ~/ 60;
        final res = await (await client
                .getUrl(Uri.parse('https://speed.cloudflare.com/__down?bytes=$bytes')))
            .close();
        await res.drain<void>().timeout(const Duration(seconds: 55));
      }
    } catch (e) {
      _log('background traffic: $e');
    } finally {
      client.close(force: true);
    }
  }

  Future<void> refreshServers() async {""")
sub(C, "import 'dart:async';", "import 'dart:async';\nimport 'dart:io' show HttpClient;")

cut(X, "              ListTile(\n                  title: const Text('Protocol'),", "              _choice('Anti-filtering (TCP)'")
sub(X, "_choice('Anti-filtering (TCP)',", """SwitchListTile(
                  title: const Text('Prevent disconnecting'),
                  subtitle: const Text('A tiny request every minute'),
                  value: app.store.opts['keep'] == true,
                  onChanged: (v) => app.setOpt('keep', v)),
              _choice(
                  'Decoy traffic',
                  '${app.store.opts['decoy'] ?? '0'}',
                  const {'0': 'Off', '5': '5 MB/h', '20': '20 MB/h', '50': '50 MB/h', 'custom': 'Custom'},
                  (v) => app.setOpt('decoy', v)),
              if (app.store.opts['decoy'] == 'custom') _field(app, 'decoyMb', 'Decoy MB per hour'),
              _choice('Anti-filtering',""")
sub(B, "        // HTTPS proxies carry TCP only\n", "        // HTTPS proxies carry TCP only\n        {'ip_version': 6, 'action': 'reject'},\n")
# --- auto-save per network, global split tunnel, DNS choice, compact test, nav bar ---
sub(C, "'iran', 'lastFp', 'lastPort'", "'lastFp', 'dnsMode'")
sub(C, "'proto', 'wg', 'include', 'apps', 'entries',", "")
cut(C, "  /// Loads this network's own settings", "  void _keepProfile()", """  /// A network seen for the first time starts with the current settings; after that
  /// every change made on it is saved by itself.
  Future<void> useNetwork() async {
    final name = await engine.network();
    if (name.isEmpty) return;
    network = name;
    final own = profiles[name] as Map<String, dynamic>?;
    if (own != null) {
      _restore(own);
    } else {
      store.opts['profiles'] = {...profiles, name: _snapshot()};
    }
    store.opts['applied'] = name;
    await saveAccounts();
    notifyListeners();
  }

""")
cut(C, "  Future<void> saveProfile() async {", "  /// Keep-alive and decoy", """  Future<void> saveProfile() async {
    _keepProfile();
    await saveAccounts();
  }

  Future<void> dropProfile(String name) async {
    store.opts['profiles'] = {...profiles}..remove(name);
    await saveAccounts();
    notifyListeners();
  }

""")
sub(C, "    if (link != Link.connected) return;\n    final choice", """    final here = await engine.network();
    if (link != Link.connected) {
      if (here.isNotEmpty && here != network) await useNetwork();
      return;
    }
    final choice""")
sub(C, "    _health = Timer.periodic", "    Timer(const Duration(seconds: 1), () => unawaited(useNetwork()));\n    _health = Timer.periodic")

# split tunnel: one for all networks, with a main switch
sub(B, "  final include = opts['include'] == true;", "  final splitOn = opts['splitOn'] == true;\n  final include = splitOn && opts['include'] == true;")
sub(B, "final apps = [for (final a in (opts['apps'] as List?) ?? const []) '$a']", "final apps = [for (final a in (splitOn ? opts['apps'] as List? : null) ?? const []) '$a']")
sub(B, "for (final raw in (opts['entries'] as List?) ?? const []) {", "for (final raw in (splitOn ? opts['entries'] as List? : null) ?? const []) {")
sub(B, "if (opts['iran'] == true) {", "if (splitOn && opts['iran'] == true) {")
sub(X, "_choice(\n                  'Selected items',", """SwitchListTile(
                  title: const Text('Split tunneling'),
                  value: app.store.opts['splitOn'] == true,
                  onChanged: (v) => app.setOpt('splitOn', v)),
              _choice(
                  'Selected items',""")

# DNS: default, 8.8.8.8, custom or the network's own
sub(B, "final dnsText = opt('dns').isEmpty ? 'https://1.1.1.1/dns-query' : opt('dns');", """final dnsText = opt('dnsMode') == 'google'
      ? '8.8.8.8'
      : opt('dnsMode') == 'custom' && opt('dns').isNotEmpty
          ? opt('dns')
          : 'https://1.1.1.1/dns-query';""")
sub(B, "{\n          'type': ['https', 'tls', 'tcp']", "if (opt('dnsMode') == 'local')\n          {'type': 'local', 'tag': 'dns-remote'}\n        else\n        {\n          'type': ['https', 'tls', 'tcp']")

# the certificate is read straight from a TLS handshake
cut(N, "  final port = await fragmentPort('both');\n  final client = HttpClient()", "    (int, int) tlv(int p) {", """  final raw = await Socket.connect(await lookup(host) ?? host, 443,
      timeout: const Duration(seconds: 10));
  final socket = await SecureSocket.secure(raw, host: host);
  try {
    final d = socket.peerCertificate!.der;
""")
text = (M / N).read_text(encoding="utf-8")
head, tail = text.split("Future<String> pinFor", 1)  # only inside pinFor
assert "client.close(force: true);" in tail
(M / N).write_text(head + "Future<String> pinFor" + tail.replace("client.close(force: true);", "socket.destroy();", 1), encoding="utf-8")

# Connection page: short, test result at the top
cut(X, "class ConnectionPage", "class SplitPage", r"""class ConnectionPage extends StatefulWidget {
  const ConnectionPage({super.key, required this.app});
  final AppController app;
  @override
  State<ConnectionPage> createState() => _ConnectionState();
}

class _ConnectionState extends State<ConnectionPage> {
  String _status = 'Tap to test';
  bool? _ok;
  AppController get app => widget.app;

  @override
  void initState() {
    super.initState();
    app.useNetwork();
  }

  Future<void> _test() async {
    setState(() {
      _status = 'Testing…';
      _ok = null;
    });
    var result = 'Not working';
    var ok = false;
    try {
      if (app.link == Link.connected) {
        await publicIp().timeout(const Duration(seconds: 12));
        (result, ok) = ('Working', true);
      } else if (!await hasInternet()) {
        result = 'No internet';
      } else {
        final ip = await lookup(app.selected!.dc.tunnelHostnames.first);
        (await Socket.connect(ip, 443, timeout: const Duration(seconds: 8))).destroy();
        (result, ok) = ('Server reachable', true);
      }
    } catch (_) {}
    if (mounted) {
      setState(() {
        _status = result;
        _ok = ok;
      });
    }
  }

  Widget _card(List<Widget> children) => Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(padding: const EdgeInsets.all(8), child: Column(children: children)));

  @override
  Widget build(BuildContext context) => ListenableBuilder(
      listenable: app,
      builder: (context, _) {
        final dns = '${app.store.opts['dnsMode'] ?? ''}';
        return Scaffold(
            appBar: AppBar(title: const Text('Connection')),
            body: ListView(
                key: ValueKey(app.network),
                padding: const EdgeInsets.all(16),
                children: [
                  _card([
                    ListTile(
                        leading: Icon(Icons.circle,
                            size: 12,
                            color: _ok == null ? Colors.grey : (_ok! ? Colors.tealAccent : Colors.redAccent)),
                        title: Text(_status),
                        subtitle: Text(app.network.isEmpty ? 'Unknown network' : app.network),
                        onTap: _test)
                  ]),
                  _card([
                    _choice('Anti-Censorship', app.store.netMode, netModeLabels, app.setNetMode),
                    _choice(
                        'TLS fingerprint',
                        '${app.store.opts['fp'] ?? ''}',
                        const {'': 'Default', 'chrome': 'Chrome', 'firefox': 'Firefox', 'randomized': 'Random'},
                        (v) => app.setOpt('fp', v)),
                    _field(app, 'sni', 'Custom SNI (empty = normal)'),
                    _field(app, 'ip', 'Clean server IP (empty = automatic)'),
                  ]),
                  _card([
                    _choice('DNS', dns, const {'': 'Default', 'google': '8.8.8.8', 'local': 'Local', 'custom': 'Custom'},
                        (v) => app.setOpt('dnsMode', v)),
                    if (dns == 'custom') _field(app, 'dns', 'DNS address'),
                  ]),
                  _card([
                    SwitchListTile(
                        title: const Text('Prevent disconnecting'),
                        value: app.store.opts['keep'] == true,
                        onChanged: (v) => app.setOpt('keep', v)),
                    _choice(
                        'Decoy traffic',
                        '${app.store.opts['decoy'] ?? '0'}',
                        const {'0': 'Off', '5': '5 MB/h', '20': '20 MB/h', '50': '50 MB/h', 'custom': 'Custom'},
                        (v) => app.setOpt('decoy', v)),
                    if (app.store.opts['decoy'] == 'custom') _field(app, 'decoyMb', 'Decoy MB per hour'),
                  ]),
                  if (app.profiles.isNotEmpty)
                    _card([
                      for (final name in app.profiles.keys)
                        ListTile(
                            title: Text(name),
                            trailing: IconButton(
                                icon: const Icon(Icons.delete_outline_rounded),
                                onPressed: () => app.dropProfile(name))),
                    ]),
                ]));
      });
}

""")

# Home shows the network; the app's colour continues behind the phone's buttons
sub("lib/ui/home_page.dart", "Text(app.session!.username, overflow: TextOverflow.ellipsis)", "Text(app.network.isEmpty ? 'Network' : app.network, overflow: TextOverflow.ellipsis)")
sub("lib/main.dart", "          themeMode: dark ? ThemeMode.dark : ThemeMode.light,\n", """          themeMode: dark ? ThemeMode.dark : ThemeMode.light,
          builder: (context, child) {
            final bg = Theme.of(context).scaffoldBackgroundColor;
            final icons = dark ? Brightness.light : Brightness.dark;
            return AnnotatedRegion<SystemUiOverlayStyle>(
                value: SystemUiOverlayStyle(
                    statusBarColor: Colors.transparent,
                    statusBarIconBrightness: icons,
                    systemNavigationBarColor: bg,
                    systemNavigationBarIconBrightness: icons,
                    systemNavigationBarContrastEnforced: false),
                child: ColoredBox(color: bg, child: SafeArea(top: false, child: child!)));
          },
""")
sub("lib/main.dart", "import ", "import 'package:flutter/services.dart';\nimport ")
# --- Wind X: own app id and name, protocol button on Home, no SNI / clean IP ---
for f, old, new in [
    ("lib/main.dart", "title: 'WindBro'", "title: 'Wind X'"),
    ("lib/ui/home_page.dart", "Text('WindBro'", "Text('Wind X'"),
    ("lib/ui/login_page.dart", "Text('WindBro'", "Text('Wind X'"),
    ("lib/engine.dart", "notificationTitle: 'WindBro'", "notificationTitle: 'Wind X'"),
    ("lib/controller.dart", "'WindBro ${found.version}", "'Wind X ${found.version}"),
    ("tool/patch_android.py", 'android:label="WindBro"', 'android:label="Wind X"'),
    ("tool/MainActivity.kt", '"com.windbro.INSTALL_STATUS"', '"com.windx.vpn.INSTALL_STATUS"'),
]:
    sub(f, old, new)
with open(M / "tool/patch_android.py", "a", encoding="utf-8") as f:
    f.write("""
sub(gradle, r'applicationId\\s*=\\s*"[^"]*"', 'applicationId = "com.windx.vpn"')
""")
sub(X, "                    _field(app, 'sni', 'Custom SNI (empty = normal)'),\n                    _field(app, 'ip', 'Clean server IP (empty = automatic)'),\n", "")

H2 = "lib/ui/home_page.dart"
cut(H2, "          onPressed: onAccounts,", "      ]);", """          onPressed: () => _protocols(context),
          child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 150),
              child: Column(crossAxisAlignment: CrossAxisAlignment.end, children: [
                const Text('HTTPS (TCP) ▾', style: TextStyle(fontWeight: FontWeight.w600)),
                Text(app.network.isEmpty ? 'Network' : app.network,
                    overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 12)),
              ])),
        ),
""")
with open(M / H2, "a", encoding="utf-8") as f: f.write(r"""
void _protocols(BuildContext context) {
  showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (context) {
        var note = '';
        return StatefulBuilder(
            builder: (context, set) => SafeArea(
                    child: SingleChildScrollView(
                        child: Column(mainAxisSize: MainAxisSize.min, children: [
                  const ListTile(title: Text('Protocol')),
                  ListTile(
                      title: const Text('HTTPS (TCP)'),
                      trailing: const Icon(Icons.check_rounded, color: Colors.tealAccent),
                      onTap: () => Navigator.pop(context)),
                  for (final name in const [
                    'OpenVPN (TCP)', 'OpenVPN (UDP)', 'Stealth', 'WireGuard', 'WStunnel', 'IKEv2'
                  ])
                    ListTile(
                        title: Text(name, style: const TextStyle(color: Colors.grey)),
                        trailing: const Text('soon', style: TextStyle(color: Colors.grey)),
                        onTap: () => set(() => note = '$name: coming soon')),
                  if (note.isNotEmpty)
                    Padding(padding: const EdgeInsets.all(12), child: Text(note)),
                ]))));
      });
}
""")
# --- in-app updates come from the Wind X releases ---
# the address may be written out or built from a variable, so the whole repo part is replaced
hits = 0
for p in (M / "lib").rglob("*.dart"):
    s = p.read_text(encoding="utf-8")
    t, n = re.subn(r"/repos/[^'\"\n]*?/releases/latest", "/repos/PouyaLabs/WindX/releases/latest", s)
    if n:
        p.write_text(t, encoding="utf-8")
        hits += n
if not hits:
    for p in (M / "lib").rglob("*.dart"):
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if "github" in line.lower() or "releases" in line:
                print(f"{p.relative_to(M)}:{i}: {line.strip()}")
assert hits, "update address not found, send the lines printed above"
# --- the old name is replaced everywhere, including the update file name ---
for folder in ("lib", "test"):
    for p in (M / folder).rglob("*.dart"):
        s = p.read_text(encoding="utf-8")
        t = s.replace("WindBro-android-", "WindX-android-")
        t = re.sub(r"(?<![A-Za-z0-9_])WindBro(?![A-Za-z0-9_-])", "Wind X", t)
        if t != s:
            p.write_text(t, encoding="utf-8")
print("Wind X changes applied")
