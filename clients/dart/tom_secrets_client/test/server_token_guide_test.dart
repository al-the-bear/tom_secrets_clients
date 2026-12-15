// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The guide to a server's own token (protocol.md 6.14). Demo data only.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';

void main() {
  test('a read-only server: its name, the repositories, Contents read, the '
      'page prefilled', () {
    const guide = TomSecretsServerTokenGuide(
      host: 'web1',
      repositories: ['demo/web-vaults', 'demo/web-control'],
      readOnly: true,
    );
    expect(guide.name, 'tsm-web1');
    expect(guide.owner, 'demo');
    expect(guide.permissions, {'contents': 'read', 'metadata': 'read'});
    final page = guide.newTokenPage;
    expect(page.path, '/settings/personal-access-tokens/new');
    expect(page.queryParameters, containsPair('name', 'tsm-web1'));
    expect(page.queryParameters, containsPair('target_name', 'demo'));
    expect(page.queryParameters, containsPair('expires_in', '366'));
    expect(page.queryParameters, containsPair('contents', 'read'));
    expect(
      guide.steps.join('\n'),
      contains('demo/web-vaults, demo/web-control'),
    );
  });

  test('a writable server across owners', () {
    const guide = TomSecretsServerTokenGuide(
      host: 'db',
      repositories: ['a/vaults', 'b/control'],
      readOnly: false,
    );
    expect(guide.owner, isNull);
    expect(guide.permissions['contents'], 'write');
    expect(
      guide.newTokenPage.queryParameters.containsKey('target_name'),
      isFalse,
    );
  });
}
