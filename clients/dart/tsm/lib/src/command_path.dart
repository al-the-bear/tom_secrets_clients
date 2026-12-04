// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The program `tsm run` starts, found as the OS would find it, so `tsm`
/// can tell the service which program receives the values (protocol.md
/// 5.2, 7.3) and then start exactly that file.
library;

import 'dart:io';

/// The real path of the program [name] names, found as the OS starts it, or
/// null when there is none:
///
/// - a name with a path separator: that file, relative to
///   [workingDirectory];
/// - a bare name: the first executable file of that name in the `PATH` of
///   [environment] (on Windows the working directory first, as `cmd.exe`
///   does, and each extension of `PATHEXT` when the name has none).
///
/// Symbolic links are resolved: the service pins the file itself.
String? tsmResolveCommand(
  String name,
  Map<String, String> environment,
  String workingDirectory, {
  String? operatingSystem,
}) {
  if (name.isEmpty) return null;
  final windows = (operatingSystem ?? Platform.operatingSystem) == 'windows';
  final separator = windows ? ';' : ':';
  final candidates = <String>[];
  if (name.contains('/') || (windows && name.contains(r'\'))) {
    candidates.add(_join(workingDirectory, name, windows));
  } else {
    final path = _variable(environment, 'PATH', windows) ?? '';
    final dirs = [
      if (windows) workingDirectory,
      for (final d in path.split(separator))
        if (d.isNotEmpty) d,
    ];
    for (final d in dirs) {
      candidates.add(_join(d, name, windows));
    }
  }
  final extensions = windows && !name.contains('.')
      ? (_variable(environment, 'PATHEXT', windows) ?? '.COM;.EXE;.BAT;.CMD')
            .split(';')
            .where((e) => e.isNotEmpty)
            .toList()
      : const [''];
  for (final c in candidates) {
    for (final e in extensions) {
      final file = File('$c$e');
      if (_isProgram(file, windows)) return file.resolveSymbolicLinksSync();
    }
  }
  return null;
}

String _join(String dir, String name, bool windows) {
  if (File(name).isAbsolute ||
      (windows && RegExp(r'^[A-Za-z]:[\\/]').hasMatch(name))) {
    return name;
  }
  final sep = windows ? r'\' : '/';
  return dir.endsWith(sep) || dir.endsWith('/') ? '$dir$name' : '$dir$sep$name';
}

/// The variable [name] of [environment]; on Windows in any case.
String? _variable(Map<String, String> environment, String name, bool windows) {
  if (!windows) return environment[name];
  for (final e in environment.entries) {
    if (e.key.toUpperCase() == name) return e.value;
  }
  return null;
}

/// Whether [file] is a file the OS would start: on Unix one with an
/// executable bit.
bool _isProgram(File file, bool windows) {
  final stat = file.statSync();
  if (stat.type != FileSystemEntityType.file &&
      stat.type != FileSystemEntityType.link) {
    return false;
  }
  if (stat.type == FileSystemEntityType.link &&
      File(file.resolveSymbolicLinksSync()).statSync().type !=
          FileSystemEntityType.file) {
    return false;
  }
  return windows || (file.statSync().mode & 0x49) != 0;
}
