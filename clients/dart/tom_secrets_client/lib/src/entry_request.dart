// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Requested entries (protocol.md 5.11): the fields a program asks
/// the user to fill, what `entry.request` and `entry.state` answer (never a
/// value), and the `tsm-entry:` link that opens an entry in the app.
library;

/// The scheme of a link that opens an entry in the app.
const String tomSecretsEntryLinkScheme = 'tsm-entry';

/// The link that opens the entry [uuid] (32 hex digits) of [store] in the
/// app: `tsm-entry:<store>/~<uuid>`, with `<realm>:` before the store for a
/// further realm.
String tomSecretsEntryLink(String store, String uuid, {String? realm}) =>
    '$tomSecretsEntryLinkScheme:${realm == null ? '' : '$realm:'}'
    '$store/~${uuid.toLowerCase()}';

/// The uuid reference a `tsm-entry:` [link] names (`[<realm>:]<store>/~<uuid>`),
/// or null for text that is no such link.
String? tomSecretsEntryLinkReference(String link) {
  final text = link.trim();
  const prefix = '$tomSecretsEntryLinkScheme:';
  if (!text.toLowerCase().startsWith(prefix)) return null;
  final reference = Uri.decodeComponent(text.substring(prefix.length));
  return RegExp(r'^([a-z0-9_-]+:)?[^/~]+/~[0-9a-fA-F]{32}$').hasMatch(reference)
      ? reference
      : null;
}

/// What a requested field holds.
enum TomSecretRequestedFieldKind {
  /// A plain text field.
  text,

  /// A protected field (the default).
  secret,

  /// A file, kept as the attachment named like the field.
  file,
}

/// A field a program asks the user to fill: its [name] (the field or
/// attachment name), [kind], and the [label] and [hint] the app shows.
final class TomSecretRequestedField {
  /// A requested field.
  const TomSecretRequestedField(
    this.name, {
    this.kind = TomSecretRequestedFieldKind.secret,
    this.label,
    this.hint,
  });

  /// The field or attachment name.
  final String name;

  /// What it holds.
  final TomSecretRequestedFieldKind kind;

  /// What the app shows as its name, or null (the name).
  final String? label;

  /// Where to find it, or null.
  final String? hint;

  /// As the wire writes it.
  Map<String, Object?> toJson() => {
    'name': name,
    'kind': kind.name,
    'label': ?label,
    'hint': ?hint,
  };
}

/// What `entry.request` answers.
final class TomSecretRequested {
  /// The requested entry [ref] of [store] ([uuid]) and its [link].
  const TomSecretRequested({
    required this.ref,
    required this.store,
    required this.uuid,
    required this.link,
    required this.existed,
  });

  /// The entry's canonical reference.
  final String ref;

  /// The store.
  final String store;

  /// The entry's UUID, 32 lower-case hex digits.
  final String uuid;

  /// The link that opens it in the app (`tsm-entry:...`).
  final String link;

  /// Whether the entry was there already (its values kept).
  final bool existed;

  @override
  String toString() => 'TomSecretRequested($ref, $uuid)';
}

/// Who requested an entry and why (`entry.fields.requested`).
final class TomSecretRequestMarker {
  /// A marker.
  const TomSecretRequestMarker({
    required this.program,
    required this.purpose,
    required this.at,
    this.client,
  });

  /// The program that asked, as the service measured it.
  final String program;

  /// The name it gave itself, or null.
  final String? client;

  /// Why it asked.
  final String purpose;

  /// When it asked.
  final DateTime at;
}

/// What `entry.state` answers: which fields are set, never a value.
final class TomSecretFieldStates {
  /// The states of the entry [ref] of [store] ([uuid]).
  TomSecretFieldStates({
    required this.ref,
    required this.store,
    required this.uuid,
    required Map<String, bool> fields,
    this.requested,
  }) : fields = Map.unmodifiable(fields);

  /// The entry's canonical reference.
  final String ref;

  /// The store.
  final String store;

  /// The entry's UUID.
  final String uuid;

  /// Each field: whether it is set.
  final Map<String, bool> fields;

  /// Who requested the entry, or null for an entry no program requested.
  final TomSecretRequestMarker? requested;

  /// Whether every field reported is set.
  bool get allSet => fields.values.every((set) => set);

  @override
  String toString() => 'TomSecretFieldStates($ref, $fields)';
}
