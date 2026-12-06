// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// A request refused because the program was started with an injection
// variable (protocol.md 7.1): tsm names the variables, says to start the
// program without them, and names the setting that allows them for
// development secrets on a development device (decision 83). Demo values
// only.

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_tsm/tom_secrets_tsm.dart';

void main() {
  test('denied, reason injected: the variables, starting without them, and '
      'the setting that allows them for development secrets only; exit 5', () {
    final err = StringBuffer();
    final context = TsmContext(
      TsmIo(
        writeOut: (_) {},
        err: err,
        readSecret: (_) async => null,
        readLine: () async => null,
        environment: const {},
        keychain: () async => null,
        executableDirectory: null,
        runCommand: (_, _) async => 0,
      ),
    );
    final code = context.clientError(
      TomSecretsClientException(
        TomSecretsErrorKind.denied,
        'the program was started with NODE_OPTIONS, PYTHONPATH',
        details: const {
          'reason': 'injected',
          'variables': ['NODE_OPTIONS', 'PYTHONPATH'],
        },
      ),
    );
    expect(code, 5);
    expect(err.toString(), contains('(reason injected)'));
    expect(
      err.toString(),
      contains('start the program without them'),
    );
    expect(
      err.toString(),
      contains('Only for development secrets on a development device'),
    );
    expect(
      err.toString(),
      contains(
        'tsm settings set allowedInjectionVariables=NODE_OPTIONS,PYTHONPATH',
      ),
    );
  });
}
