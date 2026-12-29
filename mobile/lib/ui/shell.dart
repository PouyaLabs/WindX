/// The four tabs, and the low-data warning that can appear over any of them.
library;

import 'package:flutter/material.dart';

import '../controller.dart';
import 'accounts_page.dart';
import 'home_page.dart';
import 'servers_page.dart';
import 'settings_page.dart';
import 'test_dialog.dart';

class Shell extends StatefulWidget {
  const Shell({super.key, required this.app});
  final AppController app;
  @override
  State<Shell> createState() => _ShellState();
}

class _ShellState extends State<Shell> {
  int _tab = 0;

  @override
  void initState() {
    super.initState();
    widget.app.onLowData = _lowData;
    widget.app.onProtocolTest = _protocolTest;
  }

  @override
  void dispose() {
    widget.app.onLowData = null;
    widget.app.onProtocolTest = null;
    super.dispose();
  }

  void _go(int tab) => setState(() => _tab = tab);

  /// Open for as long as the test runs, then closed (only this dialog, whatever lies over it).
  void _protocolTest() {
    final app = widget.app;
    final navigator = Navigator.of(context, rootNavigator: true);
    final route = DialogRoute<void>(
        context: context, barrierDismissible: false, builder: (_) => TestDialog(app: app));
    void close() {
      if (app.testState.value != null) return;
      app.testState.removeListener(close);
      if (route.isActive) navigator.removeRoute(route);
    }

    app.testState.addListener(close);
    navigator.push(route);
  }

  void _lowData(String text) {
    showDialog<void>(
      context: context,
      builder: (dialog) => AlertDialog(
        icon: const Icon(Icons.data_usage_rounded),
        title: const Text('Data is running out'),
        content: Text(text),
        actions: [
          TextButton(onPressed: () => Navigator.pop(dialog), child: const Text('OK')),
          FilledButton(
              onPressed: () {
                Navigator.pop(dialog);
                _go(2);
              },
              child: const Text('Accounts')),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final app = widget.app;
    final pages = [
      HomePage(app: app, onServers: () => _go(1), onAccounts: () => _go(2)),
      ServersPage(app: app, onPicked: () => _go(0)),
      AccountsPage(app: app, onUse: () => _go(0)),
      SettingsPage(app: app),
    ];
    return Scaffold(
      body: IndexedStack(index: _tab, children: [
        for (var i = 0; i < pages.length; i++) TickerMode(enabled: i == _tab, child: pages[i])
      ]),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tab,
        onDestinationSelected: _go,
        destinations: const [
          NavigationDestination(
              icon: Icon(Icons.shield_outlined),
              selectedIcon: Icon(Icons.shield_rounded),
              label: 'Home'),
          NavigationDestination(
              icon: Icon(Icons.public_outlined),
              selectedIcon: Icon(Icons.public_rounded),
              label: 'Servers'),
          NavigationDestination(
              icon: Icon(Icons.group_outlined),
              selectedIcon: Icon(Icons.group_rounded),
              label: 'Accounts'),
          NavigationDestination(
              icon: Icon(Icons.tune_outlined),
              selectedIcon: Icon(Icons.tune_rounded),
              label: 'Settings'),
        ],
      ),
    );
  }
}
