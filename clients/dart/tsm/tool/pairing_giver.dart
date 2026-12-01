// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A demo giving machine for checks of `tsm pair` that run outside the
/// test runner (the Windows system install's check,
/// `tom_secrets_build/windows/system_install_check.ps1`): it makes a demo
/// primary vault, opens a pairing window on the loopback and gives that
/// vault to whoever pairs with the code. Demo data only.
///
/// `dart run tool/pairing_giver.dart VAULT_FOLDER MASTER_PASSWORD` prints
/// one JSON line `{"port": N, "code": "..."}`, then `paired DEVICE` once
/// the pairing is done, and ends.
library;

import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_core/tom_secrets_core.dart';

Future<void> main(List<String> args) async {
  if (args.length != 2) {
    stderr.writeln('usage: pairing_giver.dart <vault folder> <password>');
    exit(64);
  }
  final folder = Directory(args[0])..createSync(recursive: true);
  final path = '${folder.path}${Platform.pathSeparator}primary.kdbx';
  final primary = tomSecretsNewVault(
    Credentials(ProtectedValue.fromString(args[1])),
    'primary',
  );
  final db = primary.createGroup(parent: primary.body.rootGroup, name: 'Db');
  final entry = KdbxEntry.create(primary, db)
    ..setString(KdbxKeyCommon.TITLE, PlainValue('Main'))
    ..setString(KdbxKeyCommon.USER_NAME, PlainValue('demo-user'))
    ..setString(
      KdbxKeyCommon.PASSWORD,
      ProtectedValue.fromString('demo-db-pw'),
    );
  db.addEntry(entry);
  File(path).writeAsBytesSync(await primary.save());

  final giver = TomSecretsTrust.create('check-giver');
  final code = TomSecretsPairingCode.generate();
  final window = await TomSecretsPairingWindow.open(
    addresses: [InternetAddress.loopbackIPv4],
    allowLoopback: true,
    code: code,
    device: 'check-giver',
    bundleFor: (_) async => TomSecretsPairingBundle(
      vaults: [
        TomSecretsPairingVault(
          name: 'primary',
          locator: 'file:$path',
          primary: true,
        ),
      ],
      giverKeys: TomSecretsPairingPeerKeys(
        linkKey: (await giver.linkKey()).publicKey,
        approverKey: (await giver.approverKey()).publicKey,
      ),
    ),
  );
  stdout.writeln(jsonEncode({'port': window.port, 'code': code.text}));
  await stdout.flush();
  final result = await window.result;
  stdout.writeln('paired ${result.receiver}');
  await stdout.flush();
  exit(0);
}
