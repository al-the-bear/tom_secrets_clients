// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The injection variables (protocol.md 7.1): environment variables that
/// make a program run code it was not started to run, so another program
/// that starts a granted program with one of them set runs its own code
/// inside it. The service refuses a request from a process that carries
/// one; the device setting `allowedInjectionVariables` lets the named ones
/// through for development secrets on a development profile only
/// (protocol.md decision 83).
library;

/// The variables, by exact name: the dynamic linker's preload and search
/// path (Linux), the interpreters' module paths and option variables, the
/// shells' start files and the .NET profiler.
const Set<String> tomSecretsInjectionVariables = {
  // Native programs (Linux; glibc's charset modules).
  'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'GCONV_PATH',
  // Python.
  'PYTHONPATH', 'PYTHONHOME', 'PYTHONUSERBASE',
  // Node.js.
  'NODE_OPTIONS', 'NODE_PATH',
  // Perl and Ruby.
  'PERL5OPT', 'PERL5LIB', 'PERLLIB', 'RUBYOPT', 'RUBYLIB',
  // Java.
  'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS', 'CLASSPATH',
  // Dart.
  'DART_VM_OPTIONS',
  // The shells' start files.
  'BASH_ENV', 'ENV', 'ZDOTDIR',
  // .NET's profiler, which loads a library into the process (Windows).
  'COR_PROFILER', 'COR_PROFILER_PATH', 'CORECLR_PROFILER',
  'CORECLR_PROFILER_PATH',
};

/// The prefixes of the variables injecting by name pattern: every `DYLD_`
/// variable of macOS's dynamic linker.
const List<String> tomSecretsInjectionPrefixes = ['DYLD_'];

/// Whether [name] is an injection variable.
bool tomSecretsIsInjectionVariable(String name) =>
    tomSecretsInjectionVariables.contains(name) ||
    tomSecretsInjectionPrefixes.any(name.startsWith);

/// The injection variables set, with a value, in [environment] (`NAME=value`
/// entries), sorted: their names only, never their values.
List<String> tomSecretsInjectionVariablesIn(Iterable<String> environment) {
  final found = <String>{};
  for (final entry in environment) {
    final at = entry.indexOf('=');
    if (at <= 0 || at == entry.length - 1) continue;
    final name = entry.substring(0, at);
    if (tomSecretsIsInjectionVariable(name)) found.add(name);
  }
  return found.toList()..sort();
}
