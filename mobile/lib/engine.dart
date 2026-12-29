/// The only file that knows about the sing_box plugin.
library;

import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:sing_box/sing_box.dart';

import 'core/config_builder.dart';
import 'core/net.dart';
import 'core/protocols.dart';
import 'core/windscribe_api.dart';

const _native = MethodChannel('windbro/native');

class Engine {
  final _box = SingBox.instance;
  String _package = '';

  Future<void> init() async {
    _package = await _native.invokeMethod<String>('packageName') ?? '';
    await _box.initialize(const SingBoxOptions(
        android: SingBoxAndroidOptions(notificationTitle: 'WindBro')));
    try {
      await _box.requestNotificationPermission();
    } catch (_) {
      // the VPN works without it
    }
  }

  bool ikeActive = false; // Android's own IKEv2 is the connection, not the engine

  Future<bool> ikeSupported() async => await _native.invokeMethod<bool>('ikeSupported') ?? false;
  Future<bool> ikeUp() async => await _native.invokeMethod<bool>('ikeUp') ?? false;

  Future<void> startIke(IkeLogin login) async {
    await stop();
    await _native.invokeMethod(
        'ikeStart', {'server': login.host, 'user': login.user, 'password': login.password});
    adoptIke();
  }

  /// The IKEv2 connection is up (just made, or still running from before the app was closed).
  void adoptIke() => ikeActive = systemRoute = true;

  /// (received, sent) on the VPN, or null where Android doesn't say.
  Future<(int, int)?> ikeBytes() async {
    final v = await _native.invokeListMethod<int>('ikeBytes');
    return v == null ? null : (v[0], v[1]);
  }

  Stream<bool> get connected => _box
      .watchConnectionStatus()
      .map((s) => s == SingBoxConnectionStatus.connected);

  /// The engine's warnings and errors. The plugin also delivers every debug and trace line,
  /// whatever the config says; handling those slows the whole phone down.
  Stream<String> get logs => _box
      .watchLogs()
      .where((e) => e.level.isAtLeast(SingBoxLogLevel.warn))
      .map((e) => '${e.level.name}  ${e.plainMessage}');

  /// (download B/s, upload B/s, total bytes this connection)
  Stream<(num, num, num)> get traffic => _box.watchConnectionStats().map((s) {
        // the plugin's docs name these fields but not their types
        num n(Object? v) => v is num ? v : 0;
        return (n(s.downloadSpeed), n(s.uploadSpeed), n(s.downloadTotal));
      });

  Tunnel? _tunnel; // the protocol in use; Stealth and WStunnel live as long as the connection

  Future<void> start(List<String> hostnames, ProxyCreds creds, String mode) async {
    final hosts = await resolveHosts(hostnames);
    final config = buildConfig(hosts, creds.username, creds.password, _package, mode);
    await _box.connect(jsonEncode(config), applyRules: false);
    _tunnel?.close();
    _tunnel = null;
  }

  Future<void> startTunnel(Tunnel tunnel) async {
    final old = _tunnel;
    _tunnel = tunnel;
    final config = buildConfig(const [], '', '', _package, 'plain', tunnel);
    await _box.connect(jsonEncode(config), applyRules: false);
    old?.close();
  }

  /// The protocol test: local listeners only, so Android runs it without a VPN.
  Future<void> startTest(Map<String, Object> config) =>
      _box.connect(jsonEncode(config), applyRules: false, timeout: const Duration(seconds: 15));

  Future<void> stop() async {
    ikeActive = systemRoute = false;
    await _native.invokeMethod('ikeStop');
    await _box.disconnect();
    for (var i = 0; i < 50 && _box.status != SingBoxConnectionStatus.disconnected; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    _tunnel?.close();
    _tunnel = null;
  }

  Future<String> abi() async => await _native.invokeMethod<String>('abi') ?? '';
  Future<String> cacheDir() async => await _native.invokeMethod<String>('cacheDir') ?? '';
  Future<void> install(String path) => _native.invokeMethod('install', {'path': path});

  Future<void> notify(String title, String text) async {
    try {
      await _native.invokeMethod('notify', {'title': title, 'text': text});
    } catch (_) {
      // the app also shows it on screen
    }
  }
}