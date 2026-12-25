// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The image check (protocol.md 6.27: no key, key file or token is
/// ever baked into an image): `tsm doctor --image <folder | image>` finds,
/// in a folder or a container image's file system, what must never be in
/// one: a set-up data directory (its device settings container with the
/// device keys, its bootstrap, its identity key), a server's or group's key
/// file, a tsm server's keys, an enrollment token or bundle, an `age`
/// secret key, a GitHub token. The kits' build steps run it.
///
/// Names are matched anywhere; the contents of text files (no NUL byte in
/// their first 8 KiB, at most 1 MiB) are searched for the tokens and keys
/// written out in full, so a program that merely knows their prefixes is
/// not found.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'keychain_names.dart' show tomSecretsServiceIdentityFileName;

/// One thing the image check found.
typedef TomSecretsImageFinding = ({String path, String kind, String fix});

/// The file names that are never in an image, with what they are.
const Map<String, String> _names = {
  'device-settings.kdbx': 'a device settings container (device keys)',
  tomSecretsServiceIdentityFileName: 'a service identity key',
  'enrollment.json': 'a waiting enrollment',
  'owner-key.json': 'a tsm server\'s owner key',
  'server-identity.json': 'a tsm server\'s identity key',
  'server-link-key.json': 'a tsm server\'s link key',
  'owner-set.json': 'a tsm server\'s owner set',
};

/// The secrets searched for in text files, written out in full.
final Map<String, RegExp> _contents = {
  'an enrollment token': RegExp(
    r'tsmenroll1\.[a-z0-9][a-z0-9-]{2,31}\.[a-z2-7]{16}\.[A-Za-z0-9_-]{43}',
  ),
  'an age secret key': RegExp(r'AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]{50,}'),
  'a GitHub token': RegExp(
    r'(?:github_pat_[A-Za-z0-9_]{60,}|gh[pousr]_[A-Za-z0-9]{36,})',
  ),
  'an enrollment bundle': RegExp(r'"format"\s*:\s*"tsm-enrollment-bundle"'),
};

/// What a finding of [kind] asks for.
String _fixOf(String kind) => kind.contains('token') || kind.contains('bundle')
    ? 'give it to the deployment at its start (an environment variable or '
          'a mounted secret), never in the image'
    : 'the machine makes its own keys at its first start: build the image '
          'without them';

/// The findings in the folder [root]; [display] names it in the paths
/// (default the folder itself).
Future<List<TomSecretsImageFinding>> tomSecretsCheckImageFolder(
  String root, {
  String? display,
}) async {
  final findings = <TomSecretsImageFinding>[];
  final base = Directory(root).absolute.path;
  String shown(String path) {
    final relative = path.startsWith(base) ? path.substring(base.length) : path;
    // Why: a path inside an image is a Linux path, also when the image was
    // unpacked on Windows.
    return display == null ? path : '$display${relative.replaceAll(r'\', '/')}';
  }

  void found(String path, String kind) =>
      findings.add((path: shown(path), kind: kind, fix: _fixOf(kind)));

  final dir = Directory(base);
  if (!dir.existsSync()) {
    throw FileSystemException('no such folder', root);
  }
  await for (final entity in dir.list(recursive: true, followLinks: false)) {
    final path = entity.path;
    final relative = path.substring(base.length);
    if (RegExp(r'^[/\\](proc|sys|dev)([/\\]|$)').hasMatch(relative)) continue;
    if (entity is! File) continue;
    final name = path.split(RegExp(r'[/\\]')).last;
    if (_names[name] case final kind?) {
      found(path, kind);
      continue;
    }
    if (name == 'bootstrap.yaml') {
      final text = await _text(entity);
      if (text != null &&
          RegExp(r'^(primary|host_keys):', multiLine: true).hasMatch(text)) {
        found(path, 'a set-up data directory\'s bootstrap');
      }
      continue;
    }
    if (name.endsWith('.tsmx') &&
        RegExp(r'[/\\]hosts[/\\]').hasMatch(relative)) {
      found(path, 'a server\'s or group\'s key file');
      continue;
    }
    final text = await _text(entity);
    if (text == null) continue;
    for (final MapEntry(:key, :value) in _contents.entries) {
      if (value.hasMatch(text)) {
        found(path, key);
        break;
      }
    }
  }
  findings.sort((a, b) => a.path.compareTo(b.path));
  return findings;
}

/// The text of [file] when it is a text file of at most 1 MiB, else null.
Future<String?> _text(File file) async {
  try {
    final length = await file.length();
    if (length == 0 || length > 1024 * 1024) return null;
    final bytes = await file.readAsBytes();
    final head = bytes.length > 8192 ? bytes.sublist(0, 8192) : bytes;
    if (head.contains(0)) return null;
    return utf8.decode(bytes, allowMalformed: true);
  } on FileSystemException {
    return null;
  }
}

/// The findings in the container image [image]: its file system exported
/// (`docker create`, `docker export`) into a folder under [scratch], checked
/// and removed. Throws [ProcessException] when Docker cannot export it.
Future<List<TomSecretsImageFinding>> tomSecretsCheckImage(
  String image, {
  required String scratch,
  String docker = 'docker',
}) async {
  final created = await Process.run(docker, ['create', image]);
  if (created.exitCode != 0) {
    throw ProcessException(
      docker,
      ['create', image],
      '${created.stderr}'.trim(),
      created.exitCode,
    );
  }
  final container = '${created.stdout}'.trim();
  final folder = Directory(scratch).createTempSync('tsm-image-check-');
  try {
    final exported = await Process.start(docker, ['export', container]);
    final untar = await Process.start('tar', ['-x', '-C', folder.path]);
    unawaited(exported.stderr.drain<void>());
    unawaited(untar.stdout.drain<void>());
    final errors = StringBuffer();
    final reading = untar.stderr.transform(utf8.decoder).forEach(errors.write);
    await exported.stdout.pipe(untar.stdin);
    final codes = await Future.wait([exported.exitCode, untar.exitCode]);
    await reading;
    if (codes[0] != 0) {
      throw ProcessException(docker, ['export', container], '', codes[0]);
    }
    return await tomSecretsCheckImageFolder(folder.path, display: '$image:');
  } finally {
    await Process.run(docker, ['rm', container]);
    try {
      folder.deleteSync(recursive: true);
    } on FileSystemException {
      // A file the export made unreadable: left for the scratch folder.
    }
  }
}
