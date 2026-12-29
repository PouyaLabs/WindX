/// Windscribe API client: the Dart port of windscribe_api.py (GPL-3.0-or-later).
library;

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'netfix.dart';

const _clientAuthSalt = '952b4412f002315aa50751032fcaab03';
const _secureTokenSalt = 'if_you_copy_this_you_might_die_a_painful_death';
const _staticDomains = ['windscribe.com', 'totallyacdn.com'];
const _dynamicHostRecord = 'dynamic-api-host.windscribe.com';
const _userAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
    '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const _maxTunnelHosts = 4;

class ApiError implements Exception {
  ApiError(this.message, [this.code]);
  final String message;
  final String? code;
  @override
  String toString() => message;
}

/// The API could not be reached at all, so it said nothing about the account.
class NetworkError extends ApiError {
  NetworkError(super.message);
}

class Captcha {
  Captcha(this.top, this.background, this.slider);
  final int top;
  final String background, slider; // base64 images
}

class AuthToken {
  AuthToken(this.token, this.captcha);
  final String? token;
  final Captcha? captcha;
}

class Session {
  Session({
    required this.hash,
    required this.username,
    required this.isPremium,
    required this.locHash,
    required this.trafficUsed,
    required this.trafficMax,
    this.alc = const [],
  });
  final String hash, username;
  final bool isPremium;
  final String? locHash;
  final int trafficUsed, trafficMax; // trafficMax -1 = unlimited
  final List<String> alc;
  bool get unlimited => trafficMax < 0;
}

class ProxyCreds {
  ProxyCreds(this.username, this.password);
  final String username, password;
}

class DataCenter {
  DataCenter(this.id, this.city, this.nick, this.proOnly, this.hosts);
  final int id;
  final String city, nick;
  final bool proOnly;
  final List<({String hostname, int weight})> hosts;

  String get displayName => nick.isEmpty ? city : '$city – $nick';

  /// Highest-weight hosts first (stable), at most four.
  List<String> get tunnelHostnames {
    final order = List.generate(hosts.length, (i) => i)
      ..sort((a, b) {
        final byWeight = hosts[b].weight.compareTo(hosts[a].weight);
        return byWeight != 0 ? byWeight : a.compareTo(b);
      });
    return [for (final i in order.take(_maxTunnelHosts)) hosts[i].hostname];
  }
}

class Location {
  Location(this.name, this.premiumOnly, this.datacenters, [this.countryCode = '']);
  final String name, countryCode;
  final bool premiumOnly;
  final List<DataCenter> datacenters;
}

int? _int(Object? v) {
  if (v is bool) return v ? 1 : 0;
  if (v is num) return v.toInt();
  if (v is String) return num.tryParse(v)?.toInt();
  return null;
}

Map<String, dynamic> _map(Object? v) => v is Map<String, dynamic> ? v : <String, dynamic>{};

AuthToken parseAuthToken(Object? data) {
  final d = _map(data);
  final c = _map(d['captcha']);
  final captcha = c['background'] != null && c['slider'] != null
      ? Captcha(_int(c['top']) ?? 0, '${c['background']}', '${c['slider']}')
      : null;
  return AuthToken(d['token']?.toString(), captcha);
}

Session parseSession(Object? data) {
  final d = _map(data);
  final alc = d['alc'];
  final loc = d['loc_hash']?.toString() ?? '';
  return Session(
    hash: d['session_auth_hash']?.toString() ?? '',
    username: d['username']?.toString() ?? '',
    isPremium: (_int(d['is_premium']) ?? 0) != 0,
    locHash: loc.isEmpty ? null : loc,
    trafficUsed: _int(d['traffic_used']) ?? 0,
    trafficMax: d['traffic_max'] == null ? -1 : (_int(d['traffic_max']) ?? -1),
    alc: alc is List ? [for (final x in alc) '$x'] : const [],
  );
}

ProxyCreds parseCreds(Object? data) {
  final d = _map(data);
  final u = d['username'], p = d['password'];
  if (u == null || p == null) throw ApiError('ServerCredentials response had no username/password.');
  String dec(Object s) => utf8.decode(base64.decode('$s'));
  return ProxyCreds(dec(u), dec(p));
}

List<Location> parseServerList(Object? data) {
  final out = <Location>[];
  if (data is! List) return out;
  for (final loc in data) {
    final l = _map(loc);
    final dcs = <DataCenter>[];
    for (final group in (l['groups'] as List?) ?? const []) {
      final g = _map(group);
      final hosts = <({String hostname, int weight})>[];
      for (final host in (g['hosts'] as List?) ?? const []) {
        final h = _map(host);
        final name = h['hostname']?.toString().trim() ?? '';
        if (name.isNotEmpty) hosts.add((hostname: name, weight: _int(h['weight']) ?? 1));
      }
      if (hosts.isEmpty) continue;
      dcs.add(DataCenter(_int(g['id']) ?? 0, g['city']?.toString() ?? '', g['nick']?.toString() ?? '',
          (_int(g['pro']) ?? 0) != 0, hosts));
    }
    if (dcs.isEmpty) continue;
    out.add(Location(l['name']?.toString() ?? '', (_int(l['premium_only']) ?? 0) != 0, dcs,
        l['country_code']?.toString() ?? ''));
  }
  out.sort((a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()));
  return out;
}

String clientAuthHash(int t) => md5.convert(utf8.encode('$_clientAuthSalt$t')).toString();

String secureTokenSignature(String? token) =>
    sha256.convert(utf8.encode('${token ?? ''}$_secureTokenSalt')).toString();

String signedPath(String path, int t, {required bool authenticated}) {
  var s = '$path?platform=chrome&time=$t';
  if (!authenticated) s += '&client_auth_hash=${clientAuthHash(t)}';
  return s;
}

class WindscribeApi {
  /// [proxy] is a findProxy string; "DIRECT" ignores any system proxy.
  WindscribeApi({String proxy = 'DIRECT'}) : _direct = proxy == 'DIRECT' {
    _client
      ..connectionTimeout = const Duration(seconds: 10)
      ..findProxy = (_) => proxy;
  }

  final HttpClient _client = HttpClient();
  final bool _direct;
  HttpClient? _split; // used when the server name is filtered
  bool _preferSplit = false;
  String? _workingDomain;

  Future<AuthToken> requestAuthToken(String username, String password) async =>
      parseAuthToken(await _call('POST', (t) => signedPath('AuthToken/login', t, authenticated: false),
          body: {'username': username, 'password': password}));

  Future<Session> createSession(String username, String password, String? secureToken,
      {int? captchaSolution, List<int>? trailX, List<int>? trailY, String? twoFactor}) async {
    final body = <String, Object>{'username': username, 'password': password, 'session_type_id': 2};
    if (secureToken != null && secureToken.isNotEmpty) {
      body['secure_token'] = secureToken;
      body['secure_token_sig'] = secureTokenSignature(secureToken);
    }
    if (captchaSolution != null) body['captcha_solution'] = captchaSolution;
    if (trailX != null && trailY != null) body['captcha_trail'] = {'x': trailX, 'y': trailY};
    if (twoFactor != null && twoFactor.isNotEmpty) body['2fa_code'] = twoFactor;
    final s = parseSession(
        await _call('POST', (t) => signedPath('Session', t, authenticated: false), body: body));
    if (s.hash.isEmpty) throw ApiError('Sign-in returned no session.');
    return s;
  }

  Future<Session> getSession(String hash) async {
    final s = parseSession(
        await _call('GET', (t) => signedPath('Session', t, authenticated: true), bearer: hash));
    if (s.hash.isNotEmpty) return s;
    return Session(
        hash: hash,
        username: s.username,
        isPremium: s.isPremium,
        locHash: s.locHash,
        trafficUsed: s.trafficUsed,
        trafficMax: s.trafficMax,
        alc: s.alc);
  }

  Future<void> deleteSession(String hash) async {
    try {
      await _call('DELETE', (t) => signedPath('Session', t, authenticated: true),
          body: {'session_type_id': 2}, bearer: hash);
    } on ApiError {
      // already gone, or unreachable
    }
  }

  Future<ProxyCreds> getServerCredentials(String hash) async => parseCreds(
      await _call('GET', (t) => signedPath('ServerCredentials', t, authenticated: true), bearer: hash));

  /// The list as the API sends it, so it can be cached; read it with [parseServerList].
  Future<Object?> getServerListRaw(Session s) async {
    if (s.locHash == null) throw ApiError('No loc_hash in session; sign in again.');
    var path = 'serverlist/chrome/${s.isPremium ? 1 : 0}/${s.locHash}';
    if (s.alc.isNotEmpty) path += '?alc=${s.alc.join(',')}';
    return _call('GET', (_) => path, assets: true);
  }

  // --- what the VPN protocols need (the requests of the official apps) ---

  /// The server list with each server's addresses and keys.
  Future<Object?> getNodeList(Session s) async {
    if (s.locHash == null) throw ApiError('No loc_hash in session; sign in again.');
    var path = 'serverlist/mob-v2/${s.isPremium ? 1 : 0}/${s.locHash}';
    if (s.alc.isNotEmpty) path += '?alc=${s.alc.join(',')}';
    return _call('GET', (_) => path, assets: true);
  }

  Future<Object?> getPortMap(String hash) => _vpn('GET', 'PortMap', {'version': '5'}, hash);

  Future<Object?> getOpenVpnProfile(String hash) =>
      _vpn('GET', 'ServerConfigs', {'ovpn_version': '2.6'}, hash, raw: true);

  Future<ProxyCreds> getOpenVpnCredentials(String hash) async =>
      parseCreds(await _vpn('GET', 'ServerCredentials', {'type': 'openvpn'}, hash));

  Future<ProxyCreds> getIkev2Credentials(String hash) async =>
      parseCreds(await _vpn('GET', 'ServerCredentials', {'type': 'ikev2'}, hash));

  Future<Object?> wgInit(String hash, String publicKey, String deviceId) =>
      _vpn('POST', 'WgConfigs/init', {'wg_pubkey': publicKey, 'device_id': deviceId}, hash);

  Future<Object?> wgConnect(String hash, String publicKey, String hostname, String deviceId) => _vpn(
      'POST',
      'WgConfigs/connect',
      {'wg_pubkey': publicKey, 'hostname': hostname, 'device_id': deviceId, 'wg_ttl': '3600'},
      hash);

  Future<Object?> _vpn(String method, String path, Map<String, String> params, String hash,
      {bool raw = false}) {
    final get = method == 'GET';
    final query = get ? '&${Uri(queryParameters: params).query}' : '';
    return _call(method, (t) => '${signedPath(path, t, authenticated: true)}$query',
        body: get ? null : params, bearer: hash, raw: raw, form: true);
  }

  Future<Object?> _call(String method, String Function(int) path,
      {Object? body, String? bearer, bool assets = false, bool raw = false, bool form = false}) async {
    final candidates = <String>[
      if (_workingDomain != null) _workingDomain!,
      ..._staticDomains.where((d) => d != _workingDomain),
    ];
    Object? last;
    for (final domain in candidates) {
      try {
        return await _send(domain, method, path, body, bearer, assets, raw, form);
      } on ApiError {
        rethrow; // the API answered: don't retry elsewhere
      } catch (e) {
        last = e;
      }
    }
    try {
      final dyn = await _dynamicDomain();
      if (dyn != null && !candidates.contains(dyn)) {
        return await _send(dyn, method, path, body, bearer, assets, raw, form);
      }
    } on ApiError {
      rethrow;
    } catch (e) {
      last = e;
    }
    throw NetworkError('Can\'t reach the Windscribe API (all domains failed): $last');
  }

  Future<HttpClient> _splitClient() async {
    final port = await fragmentPort('both');
    return _split ??= HttpClient()
      ..connectionTimeout = const Duration(seconds: 12)
      ..findProxy = (_) => 'PROXY 127.0.0.1:$port';
  }

  /// Direct first, then with the first TLS message split (or the other way round if that worked last).
  Future<Object?> _send(String domain, String method, String Function(int) path, Object? body,
      String? bearer, bool assets, bool raw, bool form) async {
    Future<Object?> via(bool split) async => _sendWith(
        split ? await _splitClient() : _client, domain, method, path, body, bearer, assets, raw, form);
    if (!_direct) return via(false);
    final first = _preferSplit;
    try {
      return await via(first);
    } on ApiError {
      rethrow;
    } catch (_) {
      final result = await via(!first);
      _preferSplit = !first;
      return result;
    }
  }

  Future<Object?> _sendWith(HttpClient client, String domain, String method,
      String Function(int) path, Object? body, String? bearer, bool assets, bool raw, bool form) async {
    final host = '${assets ? 'assets' : 'api'}.$domain';
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final request = await client.openUrl(method, Uri.parse('https://$host/${path(now)}'));
    request.headers.set(HttpHeaders.userAgentHeader, _userAgent);
    if (bearer != null) request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $bearer');
    if (body != null) {
      final bytes = utf8.encode(
          form ? Uri(queryParameters: body as Map<String, String>).query : jsonEncode(body));
      request.headers.set(HttpHeaders.contentTypeHeader,
          form ? 'application/x-www-form-urlencoded' : 'text/plain;charset=UTF-8');
      request.contentLength = bytes.length;
      request.add(bytes);
    }
    final response = await request.close().timeout(const Duration(seconds: 15));
    final text = await response.transform(utf8.decoder).join().timeout(const Duration(seconds: 15));
    if (raw && response.statusCode < 400 && !text.trimLeft().startsWith('{')) {
      _workingDomain = domain;
      return text;
    }
    Object? parsed;
    try {
      parsed = jsonDecode(text);
    } on FormatException {
      throw HttpException('HTTP ${response.statusCode} from $host');
    }
    if (parsed is Map && parsed['errorCode'] != null) {
      throw ApiError('${parsed['errorMessage'] ?? 'Unknown error'}', '${parsed['errorCode']}');
    }
    _workingDomain = domain;
    if (parsed is Map && parsed.containsKey('data')) return parsed['data'];
    if (response.statusCode >= 400) throw ApiError('HTTP ${response.statusCode} from $host');
    return parsed;
  }

  Future<String?> _dynamicDomain() async {
    final request = await _client
        .getUrl(Uri.parse('https://1.1.1.1/dns-query?name=$_dynamicHostRecord&type=TXT'));
    request.headers.set(HttpHeaders.acceptHeader, 'application/dns-json');
    final response = await request.close().timeout(const Duration(seconds: 10));
    final doc = _map(jsonDecode(await response.transform(utf8.decoder).join()));
    final answers = doc['Answer'] as List?;
    if (answers == null || answers.isEmpty) return null;
    return _map(answers.first)['data']?.toString().replaceAll('"', '').trim();
  }
}
