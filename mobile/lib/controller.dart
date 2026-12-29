/// App state: sign-in, servers, connection, data left and account switching.
library;

import 'dart:async';

import 'package:flutter/foundation.dart';

import 'core/accounts.dart';
import 'core/benchmark.dart';
import 'core/config_builder.dart';
import 'core/net.dart';
import 'core/netfix.dart';
import 'core/protocols.dart';
import 'core/quota.dart';
import 'core/updater.dart';
import 'core/windscribe_api.dart';
import 'engine.dart';

enum Link { idle, connecting, connected, error }

typedef Server = ({String country, DataCenter dc});

class NeedsSignIn implements Exception {
  NeedsSignIn(this.message);
  final String message;
  @override
  String toString() => message;
}

/// How far the protocol test is, for its dialog.
typedef TestState = ({double done, String text, bool first});

class AppController extends ChangeNotifier {
  final store = Store();
  final engine = Engine();
  final _api = WindscribeApi();
  final _tunnelApi = WindscribeApi(proxy: 'PROXY 127.0.0.1:$probePort');

  /// Short messages for the screen; [onLowData] asks the person what to do.
  final _messages = StreamController<String>.broadcast();
  Stream<String> get messages => _messages.stream;
  void Function(String text)? onLowData;
  void Function()? onProtocolTest; // shows the test dialog
  final testState = ValueNotifier<TestState?>(null); // null when no test is running
  bool _cancelTest = false;

  bool loading = true;
  Session? session;
  ProxyCreds? _creds;
  Map<String, List<DataCenter>> usable = {};
  Map<String, String> codes = {}; // country name -> two-letter code
  final logs = <String>[];
  final logTick = ValueNotifier<int>(0); // the log screen listens to this alone
  final dark = ValueNotifier<bool>(true);
  Release? update;
  double? downloading; // 0..1 while an update is being fetched
  Timer? _updates;
  DateTime? since; // when the current connection came up
  Server? selected, linked;
  Link link = Link.idle;
  String info = '';
  num downSpeed = 0, upSpeed = 0;
  final pings = <int, int?>{};
  bool scanning = false;
  DateTime? checkedAt;
  bool switching = false;

  Timer? _poll, _health, _meter;
  (int, int)? _ikeStart, _ikeLast;
  int _meterTicks = 0;
  int _failedProbes = 0;
  bool offline = false; // showing saved data because the API was unreachable
  int _attempt = 0;
  int _busy = 0; // our own engine calls in flight
  num _seenTotal = 0, _sinceCheck = 0;
  final _warned = <String>{};

  Account? get current => session == null ? null : store.byId(store.activeId);
  int get threshold => store.warnMb * mb;
  int? get left => session == null ? null : remaining(session!.trafficUsed, session!.trafficMax);

  Future<void> start() async {
    netLog = _log;
    await store.load();
    dark.value = store.dark;
    try {
      await engine.init();
    } catch (e) {
      _say('The VPN engine could not start: $e');
    }
    engine.connected.listen(_engineChanged);
    engine.traffic.listen(_traffic);
    engine.logs.listen(_log, onError: (Object e) => _log('log stream: $e'));
    _health = Timer.periodic(const Duration(seconds: 45), (_) => _checkHealth());
    _meter = Timer.periodic(const Duration(seconds: 1), (_) => _ikeTick());
    try {
      if (store.protocol == 'ikev2' && await engine.ikeUp()) {
        engine.adoptIke(); // Android kept the VPN running while the app was closed
        _set(Link.connected, 'Connected\nIKEv2');
      }
    } catch (e) {
      _log('ikev2: $e');
    }
    final account = store.byId(store.activeId);
    if (account != null && account.signedIn) {
      try {
        await _apply(account, await _open(account));
      } catch (e) {
        _say('Could not restore your session: $e');
      }
    }
    loading = false;
    notifyListeners();
    _updates = Timer.periodic(const Duration(hours: 6), (_) => checkUpdate());
    unawaited(checkUpdate());
  }

  /// True if a newer version is waiting.
  Future<bool> checkUpdate() async {
    try {
      final found = await checkRelease(await engine.abi(), probePort);
      if (found != null && found.version != update?.version) {
        await engine.notify('Update available', 'WindBro ${found.version} is ready to install.');
      }
      update = found;
      notifyListeners();
    } catch (e) {
      _log('update check: $e');
    }
    return update != null;
  }

  /// Downloads and hands the APK to Android, which asks the person to confirm.
  Future<void> installUpdate() async {
    final release = update;
    if (release == null || downloading != null) return;
    downloading = 0;
    notifyListeners();
    try {
      final path = await downloadRelease(release, await engine.cacheDir(), probePort, (p) {
        if (p - (downloading ?? 0) < 0.01 && p < 1) return;
        downloading = p;
        notifyListeners();
      });
      await engine.install(path);
    } catch (e) {
      _log('update failed: $e');
      _say('Update failed: $e');
    } finally {
      downloading = null;
      notifyListeners();
    }
  }

  void _say(String text) => _messages.add(text);

  void _log(String line) {
    logs.add(line);
    if (logs.length > 500) logs.removeRange(0, logs.length - 500);
    logTick.value++;
  }

  void clearLogs() {
    logs.clear();
    logTick.value++;
  }

  Future<void> setDark(bool value) async {
    store.dark = dark.value = value;
    await saveAccounts();
  }

  /// The lowest ping among all servers this account can use.
  Server? get fastest {
    Server? best;
    var ms = 1 << 30;
    for (final e in usable.entries) {
      for (final d in e.value) {
        final p = pings[d.id];
        if (p != null && p < ms) {
          ms = p;
          best = (country: e.key, dc: d);
        }
      }
    }
    return best;
  }

  Future<T> _call<T>(Future<T> Function(WindscribeApi api) fn) async {
    try {
      return await fn(_api);
    } on NetworkError {
      if (link != Link.connected) rethrow;
      return fn(_tunnelApi);
    }
  }

  // ---------- sign-in ----------
  Future<AuthToken> requestToken(String user, String password) =>
      _call((a) => a.requestAuthToken(user, password));

  /// Signs in and keeps the session. With [into] null it is added to the saved accounts, and
  /// becomes the one in use only if nothing is signed in yet.
  Future<void> finishSignIn(String user, String password, AuthToken token,
      {int? solution,
      List<int>? xs,
      List<int>? ys,
      String? code,
      Account? into,
      bool keepPassword = false}) async {
    final s = await _call((a) => a.createSession(user, password, token.token,
        captchaSolution: solution, trailX: xs, trailY: ys, twoFactor: code));
    final creds = await _call((a) => a.getServerCredentials(s.hash));
    final account = into ?? store.byUser(s.username) ?? store.byUser(user) ?? store.add();
    account.user = user;
    if (keepPassword) account.password = password;
    _remember(account, s, creds);
    await store.save(); // signed in from here on, even if the server list fails
    final servers = await _call((a) => a.getServerListRaw(s));
    await _writeCache(account, s, creds, servers);
    if (session == null || account.id == store.activeId) {
      await _apply(account, (s, creds, parseServerList(servers)));
    }
    notifyListeners();
  }

  void _remember(Account a, Session s, ProxyCreds c) {
    a
      ..session = s.hash
      ..proxyUser = c.username
      ..proxyPassword = c.password
      ..used = s.trafficUsed
      ..maximum = s.trafficMax;
  }

  Future<void> _writeCache(Account a, Session s, ProxyCreds c, Object? servers) =>
      store.writeCache(a.id, {
        'username': s.username,
        'premium': s.isPremium,
        'locHash': s.locHash,
        'used': s.trafficUsed,
        'max': s.trafficMax,
        'alc': s.alc,
        'proxyUser': c.username,
        'proxyPassword': c.password,
        'servers': servers,
      });

  Future<(Session, ProxyCreds, List<Location>)?> _cached(Account a) async {
    final j = await store.readCache(a.id);
    if (j == null || !a.signedIn) return null;
    final s = Session(
      hash: a.session,
      username: '${j['username']}',
      isPremium: j['premium'] == true,
      locHash: j['locHash'] as String?,
      trafficUsed: a.used,
      trafficMax: a.maximum ?? -1,
      alc: [for (final x in (j['alc'] as List?) ?? const []) '$x'],
    );
    final creds = ProxyCreds('${j['proxyUser']}', '${j['proxyPassword']}');
    return (s, creds, parseServerList(j['servers']));
  }

  /// Fresh from the API, or the saved copy if the API can't be reached.
  Future<(Session, ProxyCreds, List<Location>)> _open(Account a) async {
    try {
      final r = await _fetch(a);
      offline = false;
      return r;
    } on NetworkError {
      final saved = await _cached(a);
      if (saved == null) rethrow;
      offline = true;
      return saved;
    }
  }

  Future<(Session, ProxyCreds, List<Location>)> _fetch(Account a) async {
    Session? s;
    if (a.signedIn) {
      try {
        s = await _call((api) => api.getSession(a.session));
      } on ApiError catch (e) {
        if (e.code != '701') rethrow; // only "session invalid" ends a saved login
        a.forgetSession();
        await store.dropCache(a.id);
        await store.save();
      }
    }
    if (s == null) {
      if (a.user.isEmpty || a.password.isEmpty) {
        throw NeedsSignIn('${a.user}: sign in again on the Accounts screen.');
      }
      final token = await requestToken(a.user, a.password);
      if (token.captcha != null) {
        throw NeedsSignIn('${a.user}: the puzzle is needed. Sign in on the Accounts screen.');
      }
      s = await _call((api) => api.createSession(a.user, a.password, token.token));
    }
    final session = s;
    if (session == null) throw StateError('Session was not initialized.');
    ProxyCreds creds;
    try {
      creds = await _call((api) => api.getServerCredentials(session.hash));
    } on ApiError {
      if (a.proxyUser.isEmpty) rethrow;
      creds = ProxyCreds(a.proxyUser, a.proxyPassword);
    }
    final servers = await _call((api) => api.getServerListRaw(session));
    _remember(a, session, creds);
    await store.save();
    await _writeCache(a, session, creds, servers);
    return (session, creds, parseServerList(servers));
  }

  Map<String, List<DataCenter>> _usable(Session s, List<Location> locations) {
    final out = <String, List<DataCenter>>{};
    for (final loc in locations) {
      final dcs = [for (final d in loc.datacenters) if (s.isPremium || !d.proOnly) d];
      if (dcs.isNotEmpty && (s.isPremium || !loc.premiumOnly)) out[loc.name] = dcs;
    }
    return out;
  }

  /// The same server if this account has it, else another city in the same country.
  Server? _find(Map<String, List<DataCenter>> list, String? country, int? id) {
    for (final entry in list.entries) {
      for (final d in entry.value) {
        if (d.id == id) return (country: entry.key, dc: d);
      }
    }
    final same = list[country];
    return same == null ? null : (country: country!, dc: same.first);
  }

  Future<void> _apply(Account account, (Session, ProxyCreds, List<Location>) r) async {
    final (s, creds, locations) = r;
    session = s;
    _creds = creds;
    usable = _usable(s, locations);
    codes = {for (final l in locations) l.name: l.countryCode};
    store.activeId = account.id;
    selected = _find(usable, store.lastCountry, store.lastServer) ??
        (usable.isEmpty ? null : (country: usable.keys.first, dc: usable.values.first.first));
    if (link == Link.connected) linked ??= selected;
    checkedAt = DateTime.now();
    await store.save();
    _schedule();
    if (pings.isEmpty) unawaited(scan());
  }

  Future<void> signOut() async {
    final s = session;
    _attempt++;
    _poll?.cancel();
    final id = store.activeId;
    store.byId(id)?.forgetSession();
    if (id != null) await store.dropCache(id);
    session = null;
    linked = null;
    store.activeId = null;
    link = Link.idle;
    notifyListeners();
    await engine.stop();
    await store.save();
    if (s != null) await _call((a) => a.deleteSession(s.hash));
  }

  Future<void> removeAccount(Account a) async {
    final hash = a.session;
    store.accounts.remove(a);
    await store.dropCache(a.id);
    await store.save();
    notifyListeners();
    if (hash.isNotEmpty) await _call((api) => api.deleteSession(hash));
  }

  Future<void> saveAccounts() async {
    await store.save();
    notifyListeners();
  }

  // ---------- servers ----------
  void select(Server server) {
    selected = server;
    notifyListeners();
  }

  Future<void> scan() async {
    if (scanning) return;
    scanning = true;
    pings.clear();
    notifyListeners();
    final all = [for (final dcs in usable.values) ...dcs];
    for (var i = 0; i < all.length; i += 8) {
      await Future.wait(all.skip(i).take(8).map((d) async {
        pings[d.id] = await latency(d.tunnelHostnames);
      }));
      notifyListeners();
    }
    scanning = false;
    notifyListeners();
  }

  // ---------- protocol ----------
  String get protocolLabel => protocolLabels[store.protocol] ?? 'Chosen at the first connection';

  Provider _provider(Session s, ProxyCreds c) => Provider(
      (fn) => _call(fn), s, c, (user) => store.wgKeys(user, newWgKeys),
      netMode: store.netMode, lastMode: store.lastMode);

  /// The four servers with the lowest ping (or the first four if none replied).
  List<(String, DataCenter)> _testServers() {
    final all = [
      for (final e in usable.entries)
        for (final d in e.value) ('${e.key}, ${d.displayName}', d)
    ]..sort((a, b) => (pings[a.$2.id] ?? 1 << 30).compareTo(pings[b.$2.id] ?? 1 << 30));
    return all.take(testServers).toList();
  }

  void cancelTest() {
    _cancelTest = true;
    final state = testState.value;
    if (state != null) testState.value = (done: state.done, text: 'Cancelling…', first: state.first);
  }

  /// Tries every protocol and remembers the best. False if cancelled or nothing worked.
  Future<bool> chooseProtocol({required bool first}) async {
    final s = session, creds = _creds;
    if (testState.value != null || s == null || creds == null || switching) return false;
    if (link == Link.connecting || link == Link.connected) {
      _say('Disconnect first, then run the test.');
      return false;
    }
    _cancelTest = false;
    final mine = _attempt;
    bool cancelled() => _cancelTest || mine != _attempt;
    void progress(double done, String text) {
      if (!_cancelTest) testState.value = (done: done, text: text, first: first);
    }

    progress(0, 'Measuring ping…');
    onProtocolTest?.call();
    _busy++; // the engine comes and goes: none of that is a connection
    try {
      while (scanning && !cancelled()) {
        await Future<void>.delayed(const Duration(milliseconds: 300));
      }
      if (cancelled()) return false;
      await engine.stop();
      final ike = await engine.ikeSupported();
      if (!ike) _log('IKEv2 is skipped: it needs Android 11 or newer.');
      final results = await runTest(
          startIke: ike ? engine.startIke : null,
          provider: _provider(s, creds),
          servers: _testServers(),
          start: engine.startTest,
          stop: engine.stop,
          progress: progress,
          cancelled: cancelled);
      report(results).forEach(_log); // readable on the Connection log screen
      store.protocol = bestOf(results);
      await store.save();
      _say('Best protocol for this network: ${protocolLabels[store.protocol]}');
      return true;
    } on Cancelled {
      return false;
    } on NothingWorks catch (e) {
      _say('$e The connection log has the details.');
      return false;
    } catch (e) {
      _log('protocol test: $e');
      _say('The protocol test failed: $e');
      return false;
    } finally {
      _busy--;
      testState.value = null;
      notifyListeners();
    }
  }

  // ---------- connection ----------
  bool get wantsSwitch =>
      link == Link.connected && selected != null && selected!.dc.id != linked?.dc.id;

  Future<void> toggle() async {
    if (link == Link.connecting || (link == Link.connected && !wantsSwitch)) {
      _attempt++;
      _set(Link.idle);
      await engine.stop();
      return;
    }
    final server = selected, creds = _creds;
    if (server == null || creds == null || testState.value != null) return;
    if (store.protocol.isEmpty && link != Link.connected) {
      if (!await chooseProtocol(first: true)) return;
    }
    await _connectWithFailover(server, creds);
  }

  /// [first], then up to two other cities of the same country, fastest first.
  Future<bool> _connectWithFailover(Server first, ProxyCreds creds, {bool skipFirst = false}) async {
    final others = [
      for (final d in usable[first.country] ?? <DataCenter>[])
        if (d.id != first.dc.id) d
    ]..sort((a, b) => (pings[a.id] ?? 1 << 30).compareTo(pings[b.id] ?? 1 << 30));
    final servers = <Server>[
      if (!skipFirst) first,
      for (final d in others.take(2)) (country: first.country, dc: d),
    ];
    for (final server in servers) {
      if (await _connect(server, creds)) {
        if (server.dc.id != first.dc.id) {
          selected = server;
          _say('${first.dc.displayName} didn’t work, using ${server.dc.displayName}.');
          notifyListeners();
        }
        return true;
      }
      if (link != Link.error) return false; // the person cancelled
    }
    return false;
  }

  /// Two failed probes in a row, with the phone itself online, move to another city.
  Future<void> _checkHealth() async {
    final server = linked, creds = _creds;
    if (link != Link.connected || _busy > 0 || switching || server == null || creds == null) return;
    try {
      await publicIp();
      _failedProbes = 0;
    } catch (_) {
      // three misses: a weak mobile network drops one or two without the server being at fault
      if (++_failedProbes < 3 || !await hasInternet()) return;
      _failedProbes = 0;
      if (link != Link.connected || _busy > 0 || switching) return;
      if ((usable[server.country]?.length ?? 0) < 2) return;
      _say('The server stopped answering. Trying another one…');
      await _connectWithFailover(server, creds, skipFirst: true);
    }
  }

  /// [as] is the account's session, when it is not (yet) the one on screen.
  Future<bool> _connect(Server server, ProxyCreds creds, [Session? as]) async {
    final mine = ++_attempt;
    final label = '${server.country}, ${server.dc.displayName}';
    _set(Link.connecting, label);
    _log('— connecting: $label —');
    _busy++;
    try {
      final ip = await _startThrough(server, creds, mine, as ?? session!);
      if (ip == null || mine != _attempt) return false;
      linked = server;
      since = DateTime.now();
      _seenTotal = 0;
      store.lastCountry = server.country;
      store.lastServer = server.dc.id;
      await store.save();
      _set(Link.connected, '$label\n${protocolLabels[store.protocol] ?? protocolLabels['proxy']}  ·  $ip');
      _schedule(now: true);
      return true;
    } catch (e) {
      if (mine != _attempt) return false;
      await engine.stop(); // never leave a half-working tunnel
      _log('connect failed: $e');
      _set(Link.error, '$e');
      return false;
    } finally {
      _busy--;
    }
  }

  /// Starts the tunnel, trying each way of getting past a filter until traffic flows.
  /// Returns the public IP, or null if cancelled.
  Future<String?> _startThrough(Server server, ProxyCreds creds, int mine, Session s) async {
    if (store.protocol.isNotEmpty && store.protocol != 'proxy') {
      return _startProtocol(server, creds, mine, s);
    }
    final modes = store.netMode == 'auto'
        ? [store.lastMode, ...netModes.where((m) => m != store.lastMode)]
        : [store.netMode];
    Object? last;
    for (final mode in modes) {
      _log('anti-filtering: ${netModeLabels[mode]}');
      await engine.start(server.dc.tunnelHostnames, creds, mode);
      if (mine != _attempt) return null;
      try {
        final ip = await publicIp().timeout(const Duration(seconds: 12));
        store.lastMode = mode;
        return ip;
      } catch (e) {
        if (mine != _attempt) return null;
        last = e;
        _log('nothing got through: $e');
        await engine.stop();
      }
    }
    throw Exception('No traffic got through this server on this network. $last');
  }

  /// The protocol the test chose; a second server of the city if the first stays silent.
  Future<String?> _startProtocol(Server server, ProxyCreds creds, int mine, Session s) async {
    final provider = _provider(s, creds);
    Object? last;
    for (var node = 0; node < 2; node++) {
      try {
        final tunnel = await provider.tunnel(store.protocol, server.dc, node);
        if (mine != _attempt) {
          tunnel.close();
          return null;
        }
        _log('protocol: ${protocolLabels[store.protocol]}');
        final login = tunnel.ike;
        if (login == null) {
          await engine.startTunnel(tunnel);
        } else {
          _ikeStart = _ikeLast = null;
          await engine.startIke(login);
        }
        // OpenVPN takes a few round trips before it carries anything
        final watch = Stopwatch()..start();
        while (mine == _attempt) {
          try {
            return await publicIp().timeout(const Duration(seconds: 8));
          } catch (_) {
            if (watch.elapsed > const Duration(seconds: 25)) rethrow;
            await Future<void>.delayed(const Duration(seconds: 1));
          }
        }
        return null;
      } catch (e) {
        if (mine != _attempt) return null;
        last = e;
        _log('nothing got through: $e');
        await engine.stop();
      }
    }
    throw Exception('No traffic got through. Try another location, or run the protocol test '
        'again in Settings. $last');
  }

  Future<void> setNetMode(String mode) async {
    store.netMode = mode;
    await store.save();
    notifyListeners();
  }

  void _set(Link state, [String text = '']) {
    link = state;
    info = text;
    if (state != Link.connected) since = null;
    if (state != Link.connected) downSpeed = upSpeed = 0;
    notifyListeners();
  }

  /// The engine reports nothing about Android's IKEv2, so it is read here once a second.
  Future<void> _ikeTick() async {
    if (!engine.ikeActive || _busy > 0 || link != Link.connected) return;
    if (++_meterTicks % 5 == 0 && !await engine.ikeUp() && engine.ikeActive && _busy == 0) {
      await engine.stop();
      _set(Link.idle, 'The VPN was stopped.');
      return;
    }
    final now = await engine.ikeBytes();
    if (now == null || link != Link.connected) return;
    final first = _ikeStart ??= now, last = _ikeLast ?? now;
    _ikeLast = now;
    _traffic((
      now.$1 > last.$1 ? now.$1 - last.$1 : 0,
      now.$2 > last.$2 ? now.$2 - last.$2 : 0,
      now.$1 > first.$1 ? now.$1 - first.$1 : 0,
    ));
  }

  void _engineChanged(bool up) {
    if (_busy > 0 || engine.ikeActive) return;
    if (up && link != Link.connected) {
      linked ??= selected; // the VPN kept running while the app was closed
      _set(Link.connected, 'Connected');
    } else if (!up && link == Link.connected) {
      _set(Link.idle, 'The VPN was stopped.');
    }
  }

  void _traffic((num, num, num) t) {
    final (down, up, total) = t;
    downSpeed = down;
    upSpeed = up;
    if (total > _seenTotal) _sinceCheck += total - _seenTotal;
    _seenTotal = total;
    // heavy use: ask the server sooner (the figure itself always comes from the server)
    if (_sinceCheck >= 100 * mb &&
        checkedAt != null &&
        DateTime.now().difference(checkedAt!) >= const Duration(seconds: 10)) {
      _sinceCheck = 0;
      _schedule(now: true);
    }
    notifyListeners();
  }

  // ---------- data left ----------
  void _schedule({bool now = false}) {
    _poll?.cancel();
    if (session == null) return;
    _poll = Timer(now ? const Duration(seconds: 1) : pollInterval(left, threshold), checkData);
  }

  Future<void> checkData() async {
    final s = session, account = current;
    if (s == null || account == null || switching) return _schedule();
    try {
      final fresh = await _call((a) => a.getSession(s.hash));
      if (session?.hash != s.hash) return;
      session = fresh;
      account
        ..used = fresh.trafficUsed
        ..maximum = fresh.trafficMax;
      checkedAt = DateTime.now();
      _sinceCheck = 0;
      await store.save();
      notifyListeners();
      await _checkQuota(account);
    } catch (e) {
      debugPrint('Could not check the data left: $e');
    }
    _schedule();
  }

  Future<void> _checkQuota(Account account) async {
    final bytes = left;
    if (bytes == null) return;
    if (bytes > threshold) {
      _warned.remove(account.id);
      return;
    }
    if (_warned.add(account.id)) {
      final text = 'Only ${fmtBytes(bytes)} left on ${account.user}.';
      await engine.notify('Data is running out', text);
      onLowData?.call(text);
    }
  }

  Future<void> setWarnMb(int value) async {
    store.warnMb = value;
    _warned.clear();
    await store.save();
    notifyListeners();
    _schedule(now: true);
  }

  Future<void> checkAll() async {
    for (final a in [...store.accounts]) {
      if (!a.signedIn) continue;
      try {
        final s = await _call((api) => api.getSession(a.session));
        a
          ..used = s.trafficUsed
          ..maximum = s.trafficMax;
      } catch (e) {
        debugPrint('Could not check ${a.user}: $e');
      }
    }
    await saveAccounts();
    _schedule(now: true);
  }

  /// The person picked another account: move to it and, if connected, to the same server.
  Future<void> switchAccount(Account account) async {
    if (switching || link == Link.connecting) return;
    switching = true;
    notifyListeners();
    final mine = _attempt;
    try {
      // fetched while the old tunnel is still up, to keep the gap short
      final r = await _open(account);
      if (mine != _attempt) return;
      final (s, creds, locations) = r;
      final reconnect = link == Link.connected;
      final target = (reconnect ? linked : selected) ?? selected;
      final server = _find(_usable(s, locations), target?.country, target?.dc.id);
      final oldServer = linked, oldCreds = _creds;
      if (reconnect) {
        if (server == null) {
          _say('${account.user} has no server in ${target?.country}. Pick another country first.');
          return;
        }
        if (!await _connect(server, creds, s)) {
          if (link != Link.error) return; // cancelled
          final problem = info;
          if (oldServer != null && oldCreds != null) await _connect(oldServer, oldCreds);
          _say('Couldn’t connect with ${account.user}: $problem');
          return;
        }
      }
      await _apply(account, r);
      if (server != null) selected = server;
      _say(server != null && target != null && server.dc.id != target.dc.id
          ? 'Switched to ${s.username}. Same city not available, using ${server.dc.displayName}.'
          : 'Now using ${s.username}.');
    } catch (e) {
      _say('Couldn’t switch account: $e');
    } finally {
      switching = false;
      notifyListeners();
    }
  }

  @override
  void dispose() {
    _poll?.cancel();
    _health?.cancel();
    _meter?.cancel();
    _updates?.cancel();
    _messages.close();
    super.dispose();
  }
}