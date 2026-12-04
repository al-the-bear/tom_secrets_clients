// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The macOS keychain as the product keeps it (configuration.md, The
/// keychain): every program keeps its secrets in **one** generic-password
/// item it makes itself (`SecItemAdd`), so the item's access list trusts
/// that program alone. Another program asking for it gets the system's
/// prompt, and an update of an ad-hoc signed program prompts once, not once
/// per secret.
///
/// - the service: `tsm.keys.service.<data directory>` (the primary's key
///   file and repository key and their next keys, the device settings
///   container's key, the slot key, the GitHub tokens and the App session,
///   the relay instance tokens);
/// - the manager app: `tsm.keys.app` (its admin keys, the remote-admin link
///   key);
/// - `tsm`: `tsm.keys.tsm` (its admin keys).
///
/// Items an older version made with the `security` command line (which
/// trust `/usr/bin/security`, so any program of the user read them without
/// a prompt) are moved into the new item once and deleted
/// ([TomSecretsKeychainBundle.migrate], [TomSecretsLegacyKeychain]).
library;

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:ffi/ffi.dart';

import 'data_directory.dart' show tomSecretsDataDirectory;
import 'keychain_names.dart' show tomSecretsKeychainService;

/// The account of the service's own item for the data directory
/// [dataDirectory]: one per data directory, so services with other data
/// directories keep their own.
String tomSecretsServiceKeychainAccount(String dataDirectory) =>
    'tsm.keys.service.'
    '${crypto.sha256.convert(utf8.encode(Directory(dataDirectory).absolute.path)).toString().substring(0, 16)}';

/// The keychain account of the service's identity key kept for the key
/// file [file] (`service-identity.json` in its data directory): one per key
/// file, so services with other data directories keep their own.
String tomSecretsServiceIdentityKeychainAccount(File file) =>
    'tsm.service-identity.'
    '${crypto.sha256.convert(utf8.encode(file.absolute.path)).toString().substring(0, 16)}';

/// The accounts the service keeps in the keychain for the data directory
/// [dataDirectory]: its identity key's item and its own item.
Set<String> tomSecretsDataDirectoryKeychainAccounts(String dataDirectory) => {
  tomSecretsServiceIdentityKeychainAccount(
    File(
      '$dataDirectory${Platform.pathSeparator}'
      '$tomSecretsServiceIdentityFileName',
    ),
  ),
  tomSecretsServiceKeychainAccount(dataDirectory),
};

/// The name of the service's identity key file in its data directory.
const String tomSecretsServiceIdentityFileName = 'service-identity.json';

/// The environment variable naming a keychain file the product's programs
/// keep their items in instead of the login keychain: for the build's and
/// the tests' scratch installations, so they never read or write the
/// user's own items (configuration.md, Environment variables).
const String tomSecretsKeychainVariable = 'TSM_KEYCHAIN';

/// The keychain file `TSM_KEYCHAIN` names for a program working on the data
/// directory [dataDirectory], or null for the login keychain.
///
/// Honoured only for a data directory other than this user's default one
/// (the one without `TSM_DATA_DIR`): a scratch installation. So the
/// variable never moves the items of the user's own installation into a
/// file of someone's choosing.
String? tomSecretsKeychainFileFor(
  String dataDirectory, {
  Map<String, String>? environment,
}) {
  final env = environment ?? Platform.environment;
  final file = env[tomSecretsKeychainVariable];
  if (file == null || file.isEmpty) return null;
  final withoutOverride = {...env}..remove('TSM_DATA_DIR');
  String real(String path) {
    final d = Directory(path);
    return d.existsSync() ? d.resolveSymbolicLinksSync() : d.absolute.path;
  }

  try {
    final own = tomSecretsDataDirectory(environment: withoutOverride);
    if (real(own) == real(dataDirectory)) return null;
  } on StateError {
    // No default data directory here: any data directory is a scratch one.
  }
  return file;
}

/// The keychain's answer when a program deletes an item another program
/// made (`errSecInvalidOwnerEdit`).
const int tomSecretsErrSecInvalidOwnerEdit = -25244;

/// Deletes the service's keychain items of the data directory
/// [dataDirectory] ([tomSecretsDataDirectoryKeychainAccounts]) from the
/// keychain [keychainPath] (null: the default one), on macOS; answers how
/// many were deleted. Deleting reads no secret and asks nothing. An item
/// another program made (the service, for a test) refuses `SecItemDelete`
/// from this one; the `security` command deletes it. For a test that
/// started the service in a scratch data directory, so the user's login
/// keychain keeps nothing of it.
int tomSecretsDeleteDataDirectoryKeychainItems(
  String dataDirectory, {
  String? keychainPath,
}) {
  if (!Platform.isMacOS) return 0;
  var deleted = 0;
  for (final account in tomSecretsDataDirectoryKeychainAccounts(
    dataDirectory,
  )) {
    final status = TomSecretsMacKeychain.instance.delete(account, keychainPath);
    if (status == 0) {
      deleted++;
    } else if (status == tomSecretsErrSecInvalidOwnerEdit) {
      final r = Process.runSync('/usr/bin/security', [
        'delete-generic-password',
        '-a',
        account,
        '-s',
        tomSecretsKeychainService,
        ?keychainPath,
      ]);
      if (r.exitCode == 0) deleted++;
    }
  }
  return deleted;
}

/// The account of the manager app's item.
const String tomSecretsAppKeychainAccount = 'tsm.keys.app';

/// The account of `tsm`'s item.
const String tomSecretsTsmKeychainAccount = 'tsm.keys.tsm';

/// Whether [account] is one of the items the product makes itself
/// (`SecItemAdd`): the programs' items and the service's identity key. The
/// migration never touches them.
bool tomSecretsIsOwnKeychainAccount(String account) =>
    account.startsWith('tsm.keys.') ||
    account.startsWith('tsm.service-identity.');

/// Whether the legacy item [handle] is the manager app's or `tsm`'s (an
/// admin key, the index of the starts, the remote-admin link key); every
/// other one is the service's.
bool tomSecretsIsAdminProgramHandle(String handle) =>
    handle.startsWith('tsm.admin.') || handle == 'tsm.remote-admin.link-key';

/// A keychain call that failed.
final class TomSecretsKeychainException implements Exception {
  /// The failure [message] with the keychain's [status].
  const TomSecretsKeychainException(this.message, this.status);

  /// What failed, in words.
  final String message;

  /// The OSStatus.
  final int status;

  @override
  String toString() =>
      'TomSecretsKeychainException: $message (OSStatus $status)';
}

/// The keychain's answer for an item that is not there.
const int tomSecretsErrSecItemNotFound = -25300;
const int _errSecDuplicateItem = -25299;
const int _errSecInteractionNotAllowed = -25308;
const int _errSecUserCanceled = -128;
const int _errSecAuthFailed = -25293;

/// What [status] means, for a message.
String tomSecretsKeychainStatusText(int status) => switch (status) {
  tomSecretsErrSecItemNotFound => 'the item is not there',
  _errSecInteractionNotAllowed =>
    'the keychain is locked, or asks for an approval this session cannot '
        'show (an SSH login)',
  _errSecUserCanceled ||
  _errSecAuthFailed => 'access was refused at the keychain prompt',
  _ => 'the keychain did not answer',
};

/// One program's secrets in one keychain item it makes itself: a JSON
/// object `{version: 1, items: {handle: value}}`. Each call reads the item
/// afresh and writes it back with `SecItemUpdate`, which keeps its access
/// list. macOS only.
final class TomSecretsKeychainBundle {
  /// The item [account] (labelled [label]) of the keychain [keychainPath]
  /// (null: the default keychain; tests use a scratch keychain).
  TomSecretsKeychainBundle({
    required this.account,
    required this.label,
    this.keychainPath,
  });

  /// The item's account.
  final String account;

  /// The item's label, as Keychain Access shows it.
  final String label;

  /// A keychain file other than the default one, or null.
  final String? keychainPath;

  TomSecretsMacKeychain get _mac => TomSecretsMacKeychain.instance;

  Map<String, String>? _decode(Uint8List bytes) {
    try {
      final json = jsonDecode(utf8.decode(bytes));
      if (json is! Map || json['items'] is! Map) return null;
      return {
        for (final MapEntry(:key, :value) in (json['items'] as Map).entries)
          if (key is String && value is String) key: value,
      };
    } on FormatException {
      return null;
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  Uint8List _encode(Map<String, String> items) => Uint8List.fromList(
    utf8.encode(jsonEncode({'version': 1, 'items': items})),
  );

  /// Every secret of the item (empty when it is not there).
  Map<String, String> readAll() {
    final (status, bytes) = _mac.read(account, keychainPath);
    if (status == tomSecretsErrSecItemNotFound) return {};
    if (status != 0 || bytes == null) {
      throw TomSecretsKeychainException(
        'the keychain item $account could not be read: '
        '${tomSecretsKeychainStatusText(status)}',
        status,
      );
    }
    final items = _decode(bytes);
    if (items == null) {
      throw TomSecretsKeychainException(
        'the keychain item $account cannot be read as the product wrote it',
        0,
      );
    }
    return items;
  }

  /// Replaces the item's secrets by [items].
  void writeAll(Map<String, String> items) {
    final bytes = _encode(items);
    try {
      var status = _mac.update(account, bytes, keychainPath);
      if (status == tomSecretsErrSecItemNotFound) {
        status = _mac.add(account, bytes, label, keychainPath);
        // Another process of the same program made it meanwhile.
        if (status == _errSecDuplicateItem) {
          status = _mac.update(account, bytes, keychainPath);
        }
      }
      if (status != 0) {
        throw TomSecretsKeychainException(
          'the keychain item $account could not be written: '
          '${tomSecretsKeychainStatusText(status)}',
          status,
        );
      }
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  /// The secret [handle], or null.
  String? read(String handle) => readAll()[handle];

  /// Keeps [value] as [handle].
  void write(String handle, String value) {
    final items = readAll();
    if (items[handle] == value) return;
    writeAll(items..[handle] = value);
  }

  /// Forgets [handle].
  void delete(String handle) {
    final items = readAll();
    if (items.remove(handle) == null) return;
    writeAll(items);
  }

  /// Whether the item can be read now without a prompt (or is not there
  /// yet, and can be made).
  bool isAvailable() {
    final (status, bytes) = _mac.read(account, keychainPath);
    bytes?.fillRange(0, bytes.length, 0);
    return status == 0 || status == tomSecretsErrSecItemNotFound;
  }

  /// Moves the legacy items of [legacy] that [owns] picks into this item
  /// and deletes them from the keychain; answers the handles moved. An item
  /// this item holds already keeps its value (the newer one), the legacy
  /// one is deleted all the same.
  Future<List<String>> migrate(
    TomSecretsLegacyKeychain legacy,
    bool Function(String handle) owns,
  ) async {
    final handles = [
      for (final h in await legacy.handles())
        if (!tomSecretsIsOwnKeychainAccount(h) && owns(h)) h,
    ];
    if (handles.isEmpty) return const [];
    final items = readAll();
    final moved = <String>[];
    for (final h in handles) {
      final value = await legacy.read(h);
      if (value == null) continue;
      items.putIfAbsent(h, () => value);
      moved.add(h);
    }
    writeAll(items);
    // Deleted only once the new item holds them.
    for (final h in moved) {
      await legacy.delete(h);
    }
    return moved;
  }
}

/// The items an older version made with the `security` command line
/// (service `tom-secrets-manager`, the handle as the account, the value as
/// base64 of its UTF-8 bytes). Their access list trusts `/usr/bin/security`,
/// so `security` reads them without a prompt: that is how they are moved.
final class TomSecretsLegacyKeychain {
  /// The legacy items of the keychain [keychainPath] (null: the default
  /// keychain search list).
  const TomSecretsLegacyKeychain({this.keychainPath});

  /// A keychain file, or null.
  final String? keychainPath;

  static const _security = '/usr/bin/security';

  List<String> get _path => [?keychainPath];

  /// The handles of the product's generic-password items (attributes only:
  /// no secret is read).
  Future<List<String>> handles() async {
    final r = await Process.run(_security, ['dump-keychain', ..._path]);
    if (r.exitCode != 0) return const [];
    final found = <String>[];
    for (final item in '${r.stdout}'.split('keychain: ').skip(1)) {
      if (!item.contains('class: "genp"')) continue;
      final service = RegExp(r'"svce"<blob>="([^"]*)"').firstMatch(item);
      final account = RegExp(r'"acct"<blob>="([^"]*)"').firstMatch(item);
      if (service?[1] == tomSecretsKeychainService && account != null) {
        found.add(account[1]!);
      }
    }
    return found;
  }

  /// The value of [handle], or null when it is not there or does not read.
  Future<String?> read(String handle) async {
    final r = await Process.run(_security, [
      'find-generic-password',
      '-a',
      handle,
      '-s',
      tomSecretsKeychainService,
      '-w',
      ..._path,
    ]);
    if (r.exitCode != 0) return null;
    try {
      return utf8.decode(base64.decode('${r.stdout}'.trim()));
    } on FormatException {
      return null;
    }
  }

  /// Deletes [handle].
  Future<void> delete(String handle) async {
    await Process.run(_security, [
      'delete-generic-password',
      '-a',
      handle,
      '-s',
      tomSecretsKeychainService,
      ..._path,
    ]);
  }
}

// ---------------------------------------------------------------- FFI

const int _kCFStringEncodingUTF8 = 0x08000100;

typedef _CFStringCreateN =
    Pointer<Void> Function(Pointer<Void>, Pointer<Utf8>, Uint32);
typedef _CFStringCreateD =
    Pointer<Void> Function(Pointer<Void>, Pointer<Utf8>, int);
typedef _CFDataCreateN =
    Pointer<Void> Function(Pointer<Void>, Pointer<Uint8>, Long);
typedef _CFDataCreateD =
    Pointer<Void> Function(Pointer<Void>, Pointer<Uint8>, int);
typedef _CFDictionaryCreateN =
    Pointer<Void> Function(
      Pointer<Void>,
      Pointer<Pointer<Void>>,
      Pointer<Pointer<Void>>,
      Long,
      Pointer<Void>,
      Pointer<Void>,
    );
typedef _CFDictionaryCreateD =
    Pointer<Void> Function(
      Pointer<Void>,
      Pointer<Pointer<Void>>,
      Pointer<Pointer<Void>>,
      int,
      Pointer<Void>,
      Pointer<Void>,
    );
typedef _CFArrayCreateN =
    Pointer<Void> Function(
      Pointer<Void>,
      Pointer<Pointer<Void>>,
      Long,
      Pointer<Void>,
    );
typedef _CFArrayCreateD =
    Pointer<Void> Function(
      Pointer<Void>,
      Pointer<Pointer<Void>>,
      int,
      Pointer<Void>,
    );
typedef _SecQueryN = Int32 Function(Pointer<Void>, Pointer<Pointer<Void>>);
typedef _SecQueryD = int Function(Pointer<Void>, Pointer<Pointer<Void>>);
typedef _SecUpdateN = Int32 Function(Pointer<Void>, Pointer<Void>);
typedef _SecUpdateD = int Function(Pointer<Void>, Pointer<Void>);
typedef _SecDeleteN = Int32 Function(Pointer<Void>);
typedef _SecDeleteD = int Function(Pointer<Void>);
typedef _SecKeychainOpenN =
    Int32 Function(Pointer<Utf8>, Pointer<Pointer<Void>>);
typedef _SecKeychainOpenD = int Function(Pointer<Utf8>, Pointer<Pointer<Void>>);

/// The few CoreFoundation and Security calls the product's keychain items
/// need: generic-password items of the service `tom-secrets-manager`, made
/// by the calling process (`SecItemAdd` without an access object, so the
/// access list trusts that process alone), read, updated in place (the
/// access list kept) and deleted. macOS only.
final class TomSecretsMacKeychain {
  TomSecretsMacKeychain._()
    : _cf = DynamicLibrary.open(
        '/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation',
      ),
      _sec = DynamicLibrary.open(
        '/System/Library/Frameworks/Security.framework/Security',
      );

  /// The one instance.
  static final TomSecretsMacKeychain instance = TomSecretsMacKeychain._();

  final DynamicLibrary _cf;
  final DynamicLibrary _sec;

  late final _stringCreate = _cf
      .lookupFunction<_CFStringCreateN, _CFStringCreateD>(
        'CFStringCreateWithCString',
      );
  late final _dataCreate = _cf.lookupFunction<_CFDataCreateN, _CFDataCreateD>(
    'CFDataCreate',
  );
  late final _dictionaryCreate = _cf
      .lookupFunction<_CFDictionaryCreateN, _CFDictionaryCreateD>(
        'CFDictionaryCreate',
      );
  late final _arrayCreate = _cf
      .lookupFunction<_CFArrayCreateN, _CFArrayCreateD>('CFArrayCreate');
  late final _release = _cf
      .lookupFunction<
        Void Function(Pointer<Void>),
        void Function(Pointer<Void>)
      >('CFRelease');
  late final _dataLength = _cf
      .lookupFunction<
        Long Function(Pointer<Void>),
        int Function(Pointer<Void>)
      >('CFDataGetLength');
  late final _dataBytes = _cf
      .lookupFunction<
        Pointer<Uint8> Function(Pointer<Void>),
        Pointer<Uint8> Function(Pointer<Void>)
      >('CFDataGetBytePtr');
  late final _itemAdd = _sec.lookupFunction<_SecQueryN, _SecQueryD>(
    'SecItemAdd',
  );
  late final _itemCopyMatching = _sec.lookupFunction<_SecQueryN, _SecQueryD>(
    'SecItemCopyMatching',
  );
  late final _itemUpdate = _sec.lookupFunction<_SecUpdateN, _SecUpdateD>(
    'SecItemUpdate',
  );
  late final _itemDelete = _sec.lookupFunction<_SecDeleteN, _SecDeleteD>(
    'SecItemDelete',
  );
  late final _keychainOpen = _sec
      .lookupFunction<_SecKeychainOpenN, _SecKeychainOpenD>('SecKeychainOpen');

  Pointer<Void> _constant(DynamicLibrary lib, String name) =>
      lib.lookup<Pointer<Void>>(name).value;

  Pointer<Void> _string(String text, List<Pointer<Void>> owned) {
    final c = text.toNativeUtf8();
    try {
      final s = _stringCreate(nullptr, c, _kCFStringEncodingUTF8);
      owned.add(s);
      return s;
    } finally {
      calloc.free(c);
    }
  }

  Pointer<Void> _data(Uint8List bytes, List<Pointer<Void>> owned) {
    final buffer = calloc<Uint8>(bytes.isEmpty ? 1 : bytes.length);
    try {
      buffer.asTypedList(bytes.length).setAll(0, bytes);
      final data = _dataCreate(nullptr, buffer, bytes.length);
      owned.add(data);
      return data;
    } finally {
      buffer.asTypedList(bytes.length).fillRange(0, bytes.length, 0);
      calloc.free(buffer);
    }
  }

  Pointer<Void> _dictionary(
    Map<Pointer<Void>, Pointer<Void>> entries,
    List<Pointer<Void>> owned,
  ) {
    final keys = calloc<Pointer<Void>>(entries.length);
    final values = calloc<Pointer<Void>>(entries.length);
    try {
      var i = 0;
      for (final MapEntry(:key, :value) in entries.entries) {
        keys[i] = key;
        values[i] = value;
        i++;
      }
      final dictionary = _dictionaryCreate(
        nullptr,
        keys,
        values,
        entries.length,
        _cf.lookup<Void>('kCFTypeDictionaryKeyCallBacks'),
        _cf.lookup<Void>('kCFTypeDictionaryValueCallBacks'),
      );
      owned.add(dictionary);
      return dictionary;
    } finally {
      calloc
        ..free(keys)
        ..free(values);
    }
  }

  /// A query for the item of [account], with [extra] entries; every object
  /// it made is in [owned], released by the caller.
  Pointer<Void> _query(
    String account,
    String? keychainPath,
    List<Pointer<Void>> owned, {
    Map<Pointer<Void>, Pointer<Void>> extra = const {},
    bool forAdd = false,
  }) {
    final entries = <Pointer<Void>, Pointer<Void>>{
      _constant(_sec, 'kSecClass'): _constant(_sec, 'kSecClassGenericPassword'),
      _constant(_sec, 'kSecAttrService'): _string(
        tomSecretsKeychainService,
        owned,
      ),
      _constant(_sec, 'kSecAttrAccount'): _string(account, owned),
      ...extra,
    };
    if (keychainPath != null) {
      final ref = calloc<Pointer<Void>>();
      final path = keychainPath.toNativeUtf8();
      try {
        if (_keychainOpen(path, ref) == 0) {
          owned.add(ref.value);
          if (forAdd) {
            entries[_constant(_sec, 'kSecUseKeychain')] = ref.value;
          } else {
            final list = calloc<Pointer<Void>>()..value = ref.value;
            final array = _arrayCreate(
              nullptr,
              list,
              1,
              _cf.lookup<Void>('kCFTypeArrayCallBacks'),
            );
            calloc.free(list);
            owned.add(array);
            entries[_constant(_sec, 'kSecMatchSearchList')] = array;
          }
        }
      } finally {
        calloc
          ..free(ref)
          ..free(path);
      }
    }
    return _dictionary(entries, owned);
  }

  void _releaseAll(List<Pointer<Void>> owned) {
    for (final o in owned.reversed) {
      if (o != nullptr) _release(o);
    }
  }

  /// Makes the item [account] holding [secret], labelled [label]: its
  /// access list trusts this process's program alone. Answers the OSStatus.
  int add(
    String account,
    Uint8List secret,
    String label,
    String? keychainPath,
  ) {
    final owned = <Pointer<Void>>[];
    try {
      final query = _query(
        account,
        keychainPath,
        owned,
        forAdd: true,
        extra: {
          _constant(_sec, 'kSecValueData'): _data(secret, owned),
          _constant(_sec, 'kSecAttrLabel'): _string(label, owned),
        },
      );
      return _itemAdd(query, nullptr);
    } finally {
      _releaseAll(owned);
    }
  }

  /// Replaces the secret of the item [account] (its access list kept).
  /// Answers the OSStatus (`errSecItemNotFound` when it is not there).
  int update(String account, Uint8List secret, String? keychainPath) {
    final owned = <Pointer<Void>>[];
    try {
      final query = _query(account, keychainPath, owned);
      final change = _dictionary({
        _constant(_sec, 'kSecValueData'): _data(secret, owned),
      }, owned);
      return _itemUpdate(query, change);
    } finally {
      _releaseAll(owned);
    }
  }

  /// The secret of the item [account] with the OSStatus.
  (int, Uint8List?) read(String account, String? keychainPath) {
    final owned = <Pointer<Void>>[];
    final result = calloc<Pointer<Void>>();
    try {
      final query = _query(
        account,
        keychainPath,
        owned,
        extra: {
          _constant(_sec, 'kSecReturnData'): _constant(_cf, 'kCFBooleanTrue'),
          _constant(_sec, 'kSecMatchLimit'): _constant(
            _sec,
            'kSecMatchLimitOne',
          ),
        },
      );
      final status = _itemCopyMatching(query, result);
      if (status != 0 || result.value == nullptr) return (status, null);
      final data = result.value;
      owned.add(data);
      final length = _dataLength(data);
      return (0, Uint8List.fromList(_dataBytes(data).asTypedList(length)));
    } finally {
      calloc.free(result);
      _releaseAll(owned);
    }
  }

  /// Deletes the item [account]; answers the OSStatus.
  int delete(String account, String? keychainPath) {
    final owned = <Pointer<Void>>[];
    try {
      return _itemDelete(_query(account, keychainPath, owned));
    } finally {
      _releaseAll(owned);
    }
  }
}
