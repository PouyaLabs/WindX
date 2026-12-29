/// Saved accounts and settings, kept in Android Keystore-backed storage.
library;

import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class Account {
  Account({
    required this.id,
    this.user = '',
    this.password = '',
    this.email = '',
    this.session = '',
    this.proxyUser = '',
    this.proxyPassword = '',
    this.used = 0,
    this.maximum,
  });

  factory Account.fromJson(Map<String, dynamic> j) => Account(
        id: '${j['id']}',
        user: '${j['user'] ?? ''}',
        password: '${j['password'] ?? ''}',
        email: '${j['email'] ?? ''}',
        session: '${j['session'] ?? ''}',
        proxyUser: '${j['proxyUser'] ?? ''}',
        proxyPassword: '${j['proxyPassword'] ?? ''}',
        used: (j['used'] as num?)?.toInt() ?? 0,
        maximum: (j['maximum'] as num?)?.toInt(),
      );

  final String id;
  String user, password, email, session, proxyUser, proxyPassword;
  int used;
  int? maximum; // null = never checked, -1 = unlimited

  bool get signedIn => session.isNotEmpty;

  void forgetSession() => session = proxyUser = proxyPassword = '';

  Map<String, Object?> toJson() => {
        'id': id,
        'user': user,
        'password': password,
        'email': email,
        'session': session,
        'proxyUser': proxyUser,
        'proxyPassword': proxyPassword,
        'used': used,
        'maximum': maximum,
      };
}

class Store {
  final _storage = const FlutterSecureStorage(
      aOptions: AndroidOptions(encryptedSharedPreferences: true));

  List<Account> accounts = [];
  String? activeId;
  int warnMb = 500;
  bool dark = true;
  String? lastCountry;
  int? lastServer;
  String netMode = 'auto', lastMode = 'plain';
  String protocol = ''; // chosen by the automatic test; empty until it has run

  Future<void> load() async {
    try {
      final raw = await _storage.read(key: 'state');
      if (raw == null) return;
      final j = jsonDecode(raw) as Map<String, dynamic>;
      accounts = [
        for (final a in j['accounts'] as List) Account.fromJson(a as Map<String, dynamic>)
      ];
      activeId = j['active'] as String?;
      warnMb = (j['warnMb'] as num?)?.toInt() ?? 500;
      lastCountry = j['lastCountry'] as String?;
      netMode = j['netMode'] as String? ?? 'auto';
      lastMode = j['lastMode'] as String? ?? 'plain';
      protocol = j['protocol'] as String? ?? '';
      dark = j['dark'] != false;
      lastServer = (j['lastServer'] as num?)?.toInt();
    } catch (_) {
      accounts = []; // unreadable (e.g. restored onto another phone): sign in again
    }
  }

  Future<void> save() => _storage.write(
      key: 'state',
      value: jsonEncode({
        'accounts': [for (final a in accounts) a.toJson()],
        'active': activeId,
        'warnMb': warnMb,
        'dark': dark,
        'lastCountry': lastCountry,
        'netMode': netMode,
        'lastMode': lastMode,
        'protocol': protocol,
        'lastServer': lastServer,
      }));

  /// One WireGuard key per Windscribe account, kept: an account has only a few key slots.
  Future<Map<String, String>> wgKeys(String user, Map<String, String> Function() make) async {
    final raw = await _storage.read(key: 'wg_$user');
    if (raw != null) return (jsonDecode(raw) as Map).cast<String, String>();
    final keys = make();
    await _storage.write(key: 'wg_$user', value: jsonEncode(keys));
    return keys;
  }

  /// What is needed to show and connect an account while the API can't be reached.
  Future<void> writeCache(String id, Map<String, Object?> data) =>
      _storage.write(key: 'cache_$id', value: jsonEncode(data));

  Future<Map<String, dynamic>?> readCache(String id) async {
    try {
      final raw = await _storage.read(key: 'cache_$id');
      return raw == null ? null : jsonDecode(raw) as Map<String, dynamic>;
    } catch (_) {
      return null;
    }
  }

  Future<void> dropCache(String id) => _storage.delete(key: 'cache_$id');

  Account add({String user = '', String password = '', String email = ''}) {
    final a = Account(
        id: '${DateTime.now().microsecondsSinceEpoch}-${accounts.length}',
        user: user,
        password: password,
        email: email);
    accounts.add(a);
    return a;
  }

  Account? byId(String? id) {
    for (final a in accounts) {
      if (a.id == id) return a;
    }
    return null;
  }

  Account? byUser(String user) {
    final key = user.trim().toLowerCase();
    for (final a in accounts) {
      if (key.isNotEmpty && a.user.trim().toLowerCase() == key) return a;
    }
    return null;
  }

  /// ARM's arm_data.json, pasted as text. Returns how many accounts were new.
  int importArm(String text) {
    final rows = (jsonDecode(text) as Map<String, dynamic>)['accounts'] as List? ?? const [];
    var added = 0;
    for (final row in rows.cast<Map<String, dynamic>>()) {
      final user = '${row['user'] ?? ''}'.trim();
      if (user.isEmpty || byUser(user) != null) continue;
      add(user: user, password: '${row['password'] ?? ''}', email: '${row['email'] ?? ''}');
      added++;
    }
    return added;
  }
}
