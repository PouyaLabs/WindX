import 'package:flutter/material.dart';

import '../controller.dart';
import '../core/netfix.dart';
import '../core/updater.dart';
import 'log_page.dart';
import 'theme.dart';

class SettingsPage extends StatelessWidget {
  const SettingsPage({super.key, required this.app});
  final AppController app;

  void _confirmSignOut(BuildContext context) {
    showDialog<void>(
      context: context,
      builder: (dialog) => AlertDialog(
        title: const Text('Sign out of this account?'),
        content: const Text('To use another account you don’t need to sign out: open Accounts.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(dialog), child: const Text('Cancel')),
          FilledButton(
              onPressed: () {
                Navigator.pop(dialog);
                app.signOut();
              },
              child: const Text('Sign out')),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('Settings')),
        body: ListView(padding: const EdgeInsets.all(16), children: [
          Panel(
            padding: 4,
            child: SwitchListTile(
              secondary: const Icon(Icons.dark_mode_rounded),
              title: const Text('Dark theme'),
              value: app.store.dark,
              onChanged: app.setDark,
            ),
          ),
          Panel(
            padding: 4,
            child: ListTile(
              leading: const Icon(Icons.notifications_active_rounded),
              title: const Text('Warn when data left is under'),
              trailing: DropdownButton<int>(
                value: app.store.warnMb,
                underline: const SizedBox.shrink(),
                items: [
                  for (final n in {200, 500, 1000, 2000, app.store.warnMb})
                    DropdownMenuItem(value: n, child: Text('$n MB'))
                ],
                onChanged: (n) {
                  if (n != null) app.setWarnMb(n);
                },
              ),
            ),
          ),
          Panel(
            padding: 4,
            child: ListTile(
              leading: const Icon(Icons.article_rounded),
              title: const Text('Connection log'),
              subtitle: const Text('Copy it when something doesn’t work'),
              trailing: const Icon(Icons.chevron_right_rounded),
              onTap: () => Navigator.push(
                  context, MaterialPageRoute<void>(builder: (_) => LogPage(app: app))),
            ),
          ),
          Panel(
            padding: 4,
            child: ListTile(
              leading: const Icon(Icons.shield_outlined),
              title: const Text('Anti-filtering'),
              subtitle: const Text('For mobile data'),
              trailing: DropdownButton<String>(
                value: app.store.netMode,
                underline: const SizedBox.shrink(),
                items: [
                  for (final e in netModeLabels.entries)
                    DropdownMenuItem(value: e.key, child: Text(e.value)),
                ],
                onChanged: (m) {
                  if (m != null) app.setNetMode(m);
                },
              ),
            ),
          ),
          Panel(
            padding: 4,
            child: ListTile(
              leading: const Icon(Icons.swap_horiz_rounded),
              title: const Text('Protocol (automatic)'),
              subtitle: Text(app.protocolLabel),
              trailing: TextButton(
                  onPressed: () => app.chooseProtocol(first: false), child: const Text('Test again')),
            ),
          ),
          Panel(
            padding: 4,
            child: ListTile(
              leading: const Icon(Icons.system_update_rounded),
              title: const Text('Version $appVersion'),
              subtitle: const Text('Check for a newer one'),
              onTap: () async {
                final messenger = ScaffoldMessenger.of(context);
                final found = await app.checkUpdate();
                messenger.showSnackBar(SnackBar(
                    content: Text(found ? 'Open Home to install it.' : 'No newer version found.')));
              },
            ),
          ),
          Panel(
            padding: 4,
            child: ListTile(
              leading: const Icon(Icons.logout_rounded, color: bad),
              title: const Text('Sign out'),
              onTap: () => _confirmSignOut(context),
            ),
          ),
          Text('With the HTTPS proxy protocol only TCP is carried: games and calls (UDP) are blocked.',
              textAlign: TextAlign.center, style: Theme.of(context).textTheme.bodySmall),
        ]),
      );
}
