// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The Dart SDK the tests run on, kept as it is: a step that places a file
/// refuses a target inside it, and a snapshot of its `bin/` tells a test
/// whether anything there changed. A `tsm` once written through a link onto
/// the SDK's `dartvm` stopped every Dart process on the machine (tsm_d23).
library;

import 'dart:io';

/// The Dart SDK this process runs on: the folder above the `bin/` that
/// holds its executable (`dart-sdk/bin/dartvm` → `dart-sdk`), links
/// resolved.
Directory tsmDartSdk() => File(
  File(Platform.resolvedExecutable).resolveSymbolicLinksSync(),
).parent.parent;

/// [path] as it would be written: the target of a link at [path] (links
/// followed), else [path] in its resolved folder.
String _writtenPath(String path) {
  final type = FileSystemEntity.typeSync(path, followLinks: false);
  if (type == FileSystemEntityType.link) {
    try {
      return File(path).resolveSymbolicLinksSync();
    } on FileSystemException {
      return Link(path).targetSync();
    }
  }
  final parent = File(path).parent;
  final folder = parent.existsSync()
      ? parent.resolveSymbolicLinksSync()
      : parent.absolute.path;
  return '$folder${Platform.pathSeparator}${File(path).uri.pathSegments.last}';
}

/// Throws [StateError] when writing [path] would write inside the Dart SDK
/// ([tsmDartSdk]), through a link or not.
void tsmRefuseSdkTarget(String path) {
  final sdk = tsmDartSdk().path;
  final written = _writtenPath(path);
  if (written == sdk || written.startsWith('$sdk${Platform.pathSeparator}')) {
    throw StateError('$path would write $written, inside the Dart SDK $sdk');
  }
}

/// What a file of the SDK's `bin/` is: its type, size, last change and,
/// for a link, its target.
typedef TsmSdkEntry = ({
  String type,
  int size,
  DateTime modified,
  String? link,
});

/// Every entry of the Dart SDK's `bin/` (not its sub-folders' contents).
Map<String, TsmSdkEntry> tsmSdkBinSnapshot() {
  final bin = Directory('${tsmDartSdk().path}${Platform.pathSeparator}bin');
  return {
    for (final e in bin.listSync(followLinks: false))
      e.uri.pathSegments.lastWhere((s) => s.isNotEmpty): () {
        final stat = e.statSync();
        return (
          type: FileSystemEntity.typeSync(
            e.path,
            followLinks: false,
          ).toString(),
          size: stat.size,
          modified: stat.modified,
          link: e is Link ? e.targetSync() : null,
        );
      }(),
  };
}

/// The VM's code signature on macOS (`codesign --verify --strict` and its
/// identifier), else null.
Future<String?> tsmVmSignature() async {
  if (!Platform.isMacOS) return null;
  final vm = '${tsmDartSdk().path}/bin/dartvm';
  if (!File(vm).existsSync()) return null;
  final verify = await Process.run('codesign', ['--verify', '--strict', vm]);
  final shown = await Process.run('codesign', ['-dv', vm]);
  final id = RegExp(
    r'^Identifier=(.*)$',
    multiLine: true,
  ).firstMatch('${shown.stderr}')?.group(1);
  return 'verify ${verify.exitCode}, identifier $id';
}
