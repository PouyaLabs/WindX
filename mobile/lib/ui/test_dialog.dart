/// What is on screen while every protocol is being tried. It cannot be tapped away.
library;

import 'package:flutter/material.dart';

import '../controller.dart';

class TestDialog extends StatefulWidget {
  const TestDialog({super.key, required this.app});
  final AppController app;
  @override
  State<TestDialog> createState() => _TestDialogState();
}

class _TestDialogState extends State<TestDialog> with SingleTickerProviderStateMixin {
  final _watch = Stopwatch()..start();
  late final _tick = AnimationController(vsync: this, duration: const Duration(seconds: 1))..repeat();

  @override
  void dispose() {
    _tick.dispose();
    super.dispose();
  }

  String _clock(int s) => '${s ~/ 60}:${(s % 60).toString().padLeft(2, '0')}';

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return PopScope(
      canPop: false,
      child: AlertDialog(
        title: const Text('Finding the best protocol'),
        content: ListenableBuilder(
          listenable: Listenable.merge([widget.app.testState, _tick]),
          builder: (context, _) {
            final state = widget.app.testState.value;
            if (state == null) return const SizedBox(height: 80);
            final passed = _watch.elapsed.inSeconds;
            var time = 'Elapsed ${_clock(passed)}';
            if (state.done > 0.15 && state.done < 1) {
              time += '  ·  about ${_clock((passed / state.done * (1 - state.done)).round())} left';
            }
            return Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(state.first
                  ? 'This test runs because it is your first connection.'
                  : 'Testing again for the network you are on now.'),
              const SizedBox(height: 8),
              Text('Usually takes 1 to 3 minutes and uses roughly 40 MB of data. Keep the app open. '
                  'If Android asks to allow the VPN, tap OK.',
                  style: theme.textTheme.bodySmall),
              const SizedBox(height: 18),
              LinearProgressIndicator(value: state.done > 0 ? state.done : null),
              const SizedBox(height: 10),
              Text(state.text, style: theme.textTheme.bodyMedium),
              Text(time, style: theme.textTheme.bodySmall),
            ]);
          },
        ),
        actions: [TextButton(onPressed: widget.app.cancelTest, child: const Text('Cancel'))],
      ),
    );
  }
}
