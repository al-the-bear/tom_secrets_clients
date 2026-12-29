// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The key of a file (protocol.md 5.7): `tom-file:sha256:<64
/// lower-case hex>`, the SHA-256 of the file's bytes as stored. A login
/// entry carries it in its URL fields (`URL`, `KP2A_URL*`) to name the file
/// whose password it holds (an office document's), and the helpers ask
/// `match`, `propose` and `rekey` with it (protocol.md 5.5).
library;

import 'package:crypto/crypto.dart' as crypto;

/// What every file key begins with.
const String tomSecretsFileKeyPrefix = 'tom-file:sha256:';

/// The entry field holding the password to modify an office file, which
/// `office-credential-tsm` answers for a password to modify (the entry's
/// `Password` is the one to open it).
const String tomSecretsOfficeModifyPasswordField = 'OfficeModifyPassword';

final RegExp _fileKey = RegExp(r'^tom-file:sha256:[0-9a-f]{64}$');

/// The key of the file whose bytes are [bytes].
String tomSecretsFileKey(List<int> bytes) =>
    '$tomSecretsFileKeyPrefix${crypto.sha256.convert(bytes)}';

/// Whether [text] is a file key: the prefix and 64 lower-case hex digits,
/// nothing else.
bool tomSecretsIsFileKey(String text) => _fileKey.hasMatch(text);
