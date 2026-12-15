// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The guide to a server's own GitHub token (protocol.md 6.14): what to
/// create on GitHub for the server machine [TomSecretsServerTokenGuide.host]
/// and the page that creates it, prefilled as far as GitHub's URL
/// parameters allow. The manager app shows it in its dialog, `tsm server
/// token` prints it.
library;

/// What a server machine's token must be.
final class TomSecretsServerTokenGuide {
  /// The token for [host], reaching [repositories] (`owner/name`: its vault
  /// repositories and its control repository), read-only when [readOnly],
  /// expiring in [expiresInDays] (GitHub allows a fine-grained token up to a
  /// year, or as the organisation's policy says).
  const TomSecretsServerTokenGuide({
    required this.host,
    required this.repositories,
    required this.readOnly,
    this.expiresInDays = 366,
    this.githubUrl = 'https://github.com',
  });

  /// The server machine.
  final String host;

  /// The repositories it must reach, and no others.
  final List<String> repositories;

  /// Whether the server is read-only (the token then only reads).
  final bool readOnly;

  /// Its lifetime in days.
  final int expiresInDays;

  /// GitHub's web address.
  final String githubUrl;

  /// Its name on GitHub: `tsm-<host>`.
  String get name => 'tsm-$host';

  /// The description GitHub shows with it.
  String get description =>
      'Tom Secrets Manager: the server $host '
      '(${readOnly ? 'read-only' : 'writes its control files'})';

  /// The owner the repositories belong to (the resource owner GitHub asks
  /// for), or null when they belong to several.
  String? get owner {
    final owners = {for (final r in repositories) r.split('/').first};
    return owners.length == 1 ? owners.single : null;
  }

  /// The permissions to pick: `Contents` and `Metadata`, each `read` or
  /// `write`.
  Map<String, String> get permissions => {
    'contents': readOnly ? 'read' : 'write',
    'metadata': 'read',
  };

  /// GitHub's page for a new fine-grained token, prefilled: name,
  /// description, owner, expiry and the permissions. The repositories are
  /// picked on the page ("Only select repositories").
  Uri get newTokenPage =>
      Uri.parse('$githubUrl/settings/personal-access-tokens/new').replace(
        queryParameters: {
          'name': name,
          'description': description,
          'target_name': ?owner,
          'expires_in': '$expiresInDays',
          ...permissions,
        },
      );

  /// The steps, in English, for a terminal (the app words them in its
  /// language).
  List<String> get steps => [
    'Open $newTokenPage',
    'Token name: $name; expiration: $expiresInDays days.',
    'Resource owner: ${owner ?? 'the owner of the repositories below'}.',
    'Repository access: "Only select repositories", exactly: '
        '${repositories.join(', ')}. Never the primary vault\'s repository.',
    'Repository permissions: Contents: '
        '${readOnly ? 'Read-only' : 'Read and write'}; Metadata: Read-only '
        '(GitHub adds it). Nothing else.',
    'Generate the token and copy it; it is checked before it is kept.',
  ];
}
