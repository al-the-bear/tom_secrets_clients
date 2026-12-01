// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The Windows calls the system install makes as an administrator (`tsm
/// install --system`, `tsm pair --system`, `tsm uninstall --system`), by SID
/// so the account names Windows shows in its own language never matter:
/// whether this process is elevated, a file's owner and protected access
/// list set from SDDL (propagated to what is inside), the account rights of
/// the service's account, and an account's SID by its name.
library;

import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

DynamicLibrary get _advapi32 => DynamicLibrary.open('advapi32.dll');
DynamicLibrary get _kernel32 => DynamicLibrary.open('kernel32.dll');

int _currentProcess() => _kernel32
    .lookupFunction<IntPtr Function(), int Function()>('GetCurrentProcess')();

void _closeHandle(int handle) =>
    _kernel32.lookupFunction<Int32 Function(IntPtr), int Function(int)>(
      'CloseHandle',
    )(handle);

int _lastError() => _kernel32.lookupFunction<Uint32 Function(), int Function()>(
  'GetLastError',
)();

Pointer<Void> _localFree(Pointer<Void> p) =>
    _kernel32.lookupFunction<
      Pointer<Void> Function(Pointer<Void>),
      Pointer<Void> Function(Pointer<Void>)
    >('LocalFree')(p);

int Function(int, int, Pointer<IntPtr>) get _openProcessToken =>
    _advapi32.lookupFunction<
      Int32 Function(IntPtr, Uint32, Pointer<IntPtr>),
      int Function(int, int, Pointer<IntPtr>)
    >('OpenProcessToken');

/// A Windows call that failed: what it was and the error code.
final class TsmWindowsException implements Exception {
  /// [what] failed with [code].
  const TsmWindowsException(this.what, this.code);

  /// What failed.
  final String what;

  /// The Windows error code.
  final int code;

  @override
  String toString() => '$what failed (Windows error $code)';
}

/// Whether this process runs elevated (an administrator's full token).
bool tsmWindowsElevated() {
  if (!Platform.isWindows) return false;
  final getInfo = _advapi32
      .lookupFunction<
        Int32 Function(IntPtr, Int32, Pointer<Uint32>, Uint32, Pointer<Uint32>),
        int Function(int, int, Pointer<Uint32>, int, Pointer<Uint32>)
      >('GetTokenInformation');
  final token = calloc<IntPtr>();
  final elevation = calloc<Uint32>();
  final length = calloc<Uint32>();
  try {
    // TOKEN_QUERY.
    if (_openProcessToken(_currentProcess(), 0x8, token) == 0) return false;
    try {
      // TokenElevation (20): TOKEN_ELEVATION {DWORD TokenIsElevated}.
      return getInfo(token.value, 20, elevation, 4, length) != 0 &&
          elevation.value != 0;
    } finally {
      _closeHandle(token.value);
    }
  } finally {
    calloc
      ..free(token)
      ..free(elevation)
      ..free(length);
  }
}

/// Enables [privileges] (`SeRestorePrivilege`, ...) in this process's
/// token; an administrator holds them disabled. Throws
/// [TsmWindowsException] when one is not held.
void tsmWindowsEnablePrivileges(List<String> privileges) {
  final lookup = _advapi32
      .lookupFunction<
        Int32 Function(Pointer<Utf16>, Pointer<Utf16>, Pointer<Uint32>),
        int Function(Pointer<Utf16>, Pointer<Utf16>, Pointer<Uint32>)
      >('LookupPrivilegeValueW');
  final adjust = _advapi32
      .lookupFunction<
        Int32 Function(
          IntPtr,
          Int32,
          Pointer<Uint8>,
          Uint32,
          Pointer<Void>,
          Pointer<Uint32>,
        ),
        int Function(
          int,
          int,
          Pointer<Uint8>,
          int,
          Pointer<Void>,
          Pointer<Uint32>,
        )
      >('AdjustTokenPrivileges');
  final token = calloc<IntPtr>();
  // TOKEN_PRIVILEGES: count, then {LUID (8 bytes), attributes (4)} each.
  final buffer = calloc<Uint8>(4 + 12 * privileges.length);
  try {
    // TOKEN_ADJUST_PRIVILEGES 0x20 | TOKEN_QUERY 0x8.
    if (_openProcessToken(_currentProcess(), 0x28, token) == 0) {
      throw TsmWindowsException('OpenProcessToken', _lastError());
    }
    try {
      buffer.cast<Uint32>()[0] = privileges.length;
      for (var i = 0; i < privileges.length; i++) {
        final name = privileges[i].toNativeUtf16();
        try {
          final at = buffer + 4 + 12 * i;
          if (lookup(nullptr, name, at.cast()) == 0) {
            throw TsmWindowsException(
              'LookupPrivilegeValue ${privileges[i]}',
              _lastError(),
            );
          }
          // SE_PRIVILEGE_ENABLED.
          (at + 8).cast<Uint32>().value = 2;
        } finally {
          calloc.free(name);
        }
      }
      if (adjust(token.value, 0, buffer, 0, nullptr, nullptr) == 0 ||
          _lastError() != 0) {
        throw TsmWindowsException(
          'AdjustTokenPrivileges ${privileges.join(', ')}',
          _lastError(),
        );
      }
    } finally {
      _closeHandle(token.value);
    }
  } finally {
    calloc
      ..free(token)
      ..free(buffer);
  }
}

/// Sets [path]'s owner and protected DACL from [sddl] (`O:<owner>D:P(...)`),
/// propagating the inheritable entries to what is inside (as
/// `SetNamedSecurityInfoW` does). With [childrenOwner], every file and
/// folder inside also gets that owner. Needs SeRestorePrivilege and
/// SeTakeOwnershipPrivilege enabled to set an owner other than oneself
/// ([tsmWindowsEnablePrivileges]). Throws [TsmWindowsException].
void tsmWindowsSecure(String path, String sddl, {bool childrenOwner = false}) {
  final convert = _advapi32
      .lookupFunction<
        Int32 Function(
          Pointer<Utf16>,
          Uint32,
          Pointer<Pointer<Void>>,
          Pointer<Uint32>,
        ),
        int Function(
          Pointer<Utf16>,
          int,
          Pointer<Pointer<Void>>,
          Pointer<Uint32>,
        )
      >('ConvertStringSecurityDescriptorToSecurityDescriptorW');
  final getOwner = _advapi32
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<Pointer<Void>>, Pointer<Int32>),
        int Function(Pointer<Void>, Pointer<Pointer<Void>>, Pointer<Int32>)
      >('GetSecurityDescriptorOwner');
  final getDacl = _advapi32
      .lookupFunction<
        Int32 Function(
          Pointer<Void>,
          Pointer<Int32>,
          Pointer<Pointer<Void>>,
          Pointer<Int32>,
        ),
        int Function(
          Pointer<Void>,
          Pointer<Int32>,
          Pointer<Pointer<Void>>,
          Pointer<Int32>,
        )
      >('GetSecurityDescriptorDacl');
  final setNamed = _advapi32
      .lookupFunction<
        Uint32 Function(
          Pointer<Utf16>,
          Int32,
          Uint32,
          Pointer<Void>,
          Pointer<Void>,
          Pointer<Void>,
          Pointer<Void>,
        ),
        int Function(
          Pointer<Utf16>,
          int,
          int,
          Pointer<Void>,
          Pointer<Void>,
          Pointer<Void>,
          Pointer<Void>,
        )
      >('SetNamedSecurityInfoW');
  final text = sddl.toNativeUtf16();
  final descriptor = calloc<Pointer<Void>>();
  final owner = calloc<Pointer<Void>>();
  final dacl = calloc<Pointer<Void>>();
  final flag = calloc<Int32>();
  final present = calloc<Int32>();
  try {
    if (convert(text, 1, descriptor, nullptr) == 0) {
      throw TsmWindowsException('the security descriptor $sddl', _lastError());
    }
    try {
      if (getOwner(descriptor.value, owner, flag) == 0 ||
          getDacl(descriptor.value, present, dacl, flag) == 0 ||
          present.value == 0) {
        throw TsmWindowsException('the security descriptor $sddl', 87);
      }
      void apply(String target, int information, Pointer<Void> d) {
        final name = target.toNativeUtf16();
        try {
          // SE_FILE_OBJECT 1.
          final code = setNamed(
            name,
            1,
            information,
            owner.value,
            nullptr,
            d,
            nullptr,
          );
          if (code != 0) {
            throw TsmWindowsException('securing $target', code);
          }
        } finally {
          calloc.free(name);
        }
      }

      // OWNER 0x1 | DACL 0x4 | PROTECTED_DACL 0x80000000.
      apply(path, 0x80000005, dacl.value);
      if (childrenOwner && Directory(path).existsSync()) {
        for (final entry in Directory(
          path,
        ).listSync(recursive: true, followLinks: false)) {
          apply(entry.path, 0x1, nullptr);
        }
      }
    } finally {
      _localFree(descriptor.value);
    }
  } finally {
    calloc
      ..free(text)
      ..free(descriptor)
      ..free(owner)
      ..free(dacl)
      ..free(flag)
      ..free(present);
  }
}

/// Grants ([add]) or removes the account right [right]
/// (`SeDebugPrivilege`, ...) of the account [sid] in the local security
/// policy. Throws [TsmWindowsException].
void tsmWindowsAccountRight(String sid, String right, {required bool add}) {
  final stringToSid = _advapi32
      .lookupFunction<
        Int32 Function(Pointer<Utf16>, Pointer<Pointer<Void>>),
        int Function(Pointer<Utf16>, Pointer<Pointer<Void>>)
      >('ConvertStringSidToSidW');
  final openPolicy = _advapi32
      .lookupFunction<
        Uint32 Function(Pointer<Void>, Pointer<Uint8>, Uint32, Pointer<IntPtr>),
        int Function(Pointer<Void>, Pointer<Uint8>, int, Pointer<IntPtr>)
      >('LsaOpenPolicy');
  final addRights = _advapi32
      .lookupFunction<
        Uint32 Function(IntPtr, Pointer<Void>, Pointer<Uint8>, Uint32),
        int Function(int, Pointer<Void>, Pointer<Uint8>, int)
      >('LsaAddAccountRights');
  final removeRights = _advapi32
      .lookupFunction<
        Uint32 Function(IntPtr, Pointer<Void>, Uint8, Pointer<Uint8>, Uint32),
        int Function(int, Pointer<Void>, int, Pointer<Uint8>, int)
      >('LsaRemoveAccountRights');
  final close = _advapi32
      .lookupFunction<Uint32 Function(IntPtr), int Function(int)>('LsaClose');
  final toWin32 = _advapi32
      .lookupFunction<Uint32 Function(Uint32), int Function(int)>(
        'LsaNtStatusToWinError',
      );
  final sidText = sid.toNativeUtf16();
  final binary = calloc<Pointer<Void>>();
  // LSA_OBJECT_ATTRIBUTES: all zero, 48 bytes on 64-bit.
  final attributes = calloc<Uint8>(48);
  final policy = calloc<IntPtr>();
  final name = right.toNativeUtf16();
  // LSA_UNICODE_STRING: Length u16, MaximumLength u16, (pad) Buffer ptr.
  final unicode = calloc<Uint8>(16);
  try {
    if (stringToSid(sidText, binary) == 0) {
      throw TsmWindowsException('the SID $sid', _lastError());
    }
    try {
      attributes.cast<Uint32>()[0] = 48;
      // POLICY_CREATE_ACCOUNT 0x10 | POLICY_LOOKUP_NAMES 0x800.
      var status = openPolicy(nullptr, attributes, 0x810, policy);
      if (status != 0) {
        throw TsmWindowsException('LsaOpenPolicy', toWin32(status));
      }
      try {
        unicode.cast<Uint16>()[0] = right.length * 2;
        unicode.cast<Uint16>()[1] = right.length * 2;
        (unicode + 8).cast<Pointer<Utf16>>().value = name;
        status = add
            ? addRights(policy.value, binary.value, unicode, 1)
            : removeRights(policy.value, binary.value, 0, unicode, 1);
        // STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034): removing a right the
        // account never had.
        if (status != 0 && !(add == false && status == 0xC0000034)) {
          throw TsmWindowsException(
            '${add ? 'granting' : 'removing'} $right',
            toWin32(status),
          );
        }
      } finally {
        close(policy.value);
      }
    } finally {
      _localFree(binary.value);
    }
  } finally {
    calloc
      ..free(sidText)
      ..free(binary)
      ..free(attributes)
      ..free(policy)
      ..free(name)
      ..free(unicode);
  }
}

/// The SID of the account [name] (`alice`, `DOMAIN\alice`), or null.
String? tsmWindowsSidOf(String name) {
  final lookup = _advapi32
      .lookupFunction<
        Int32 Function(
          Pointer<Utf16>,
          Pointer<Utf16>,
          Pointer<Uint8>,
          Pointer<Uint32>,
          Pointer<Utf16>,
          Pointer<Uint32>,
          Pointer<Int32>,
        ),
        int Function(
          Pointer<Utf16>,
          Pointer<Utf16>,
          Pointer<Uint8>,
          Pointer<Uint32>,
          Pointer<Utf16>,
          Pointer<Uint32>,
          Pointer<Int32>,
        )
      >('LookupAccountNameW');
  final toText = _advapi32
      .lookupFunction<
        Int32 Function(Pointer<Uint8>, Pointer<Pointer<Utf16>>),
        int Function(Pointer<Uint8>, Pointer<Pointer<Utf16>>)
      >('ConvertSidToStringSidW');
  final account = name.toNativeUtf16();
  final sid = calloc<Uint8>(256);
  final sidSize = calloc<Uint32>()..value = 256;
  final domain = calloc<Uint16>(512);
  final domainSize = calloc<Uint32>()..value = 512;
  final use = calloc<Int32>();
  final text = calloc<Pointer<Utf16>>();
  try {
    if (lookup(
          nullptr,
          account,
          sid,
          sidSize,
          domain.cast(),
          domainSize,
          use,
        ) ==
        0) {
      return null;
    }
    if (toText(sid, text) == 0) return null;
    final result = text.value.toDartString();
    _localFree(text.value.cast());
    return result;
  } finally {
    calloc
      ..free(account)
      ..free(sid)
      ..free(sidSize)
      ..free(domain)
      ..free(domainSize)
      ..free(use)
      ..free(text);
  }
}

/// Deletes the profile of the account [sid] (its folder and its entry in
/// the profile list), as `DeleteProfileW` does. Windows keeps a service
/// account's profile loaded until it restarts: then it throws (error 32,
/// in use) and the profile goes with a later uninstall or by hand.
void tsmWindowsDeleteProfile(String sid) {
  final delete = DynamicLibrary.open('userenv.dll')
      .lookupFunction<
        Int32 Function(Pointer<Utf16>, Pointer<Utf16>, Pointer<Utf16>),
        int Function(Pointer<Utf16>, Pointer<Utf16>, Pointer<Utf16>)
      >('DeleteProfileW');
  final text = sid.toNativeUtf16();
  try {
    if (delete(text, nullptr, nullptr) == 0) {
      final code = _lastError();
      // ERROR_FILE_NOT_FOUND: the account has no profile.
      if (code == 2) return;
      throw TsmWindowsException('deleting the profile of $sid', code);
    }
  } finally {
    calloc.free(text);
  }
}

/// The profile folder of the user [sid] (`C:\Users\alice`), from the
/// registry's profile list, or null when the user has none yet (never
/// signed in).
String? tsmWindowsProfileOf(String sid) {
  final result = Process.runSync('reg.exe', [
    'query',
    r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + sid,
    '/v',
    'ProfileImagePath',
  ]);
  if (result.exitCode != 0) return null;
  for (final line in '${result.stdout}'.split(RegExp(r'\r?\n'))) {
    final at = line.indexOf('REG_EXPAND_SZ');
    final sz = at >= 0 ? at : line.indexOf('REG_SZ');
    if (!line.contains('ProfileImagePath') || sz < 0) continue;
    final value = line
        .substring(sz)
        .replaceFirst(RegExp(r'^REG_(EXPAND_)?SZ\s+'), '')
        .trim();
    return value.replaceAllMapped(
      RegExp('%([A-Za-z0-9_]+)%'),
      (m) => Platform.environment[m[1]] ?? m[0]!,
    );
  }
  return null;
}
