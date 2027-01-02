#!/usr/bin/env python3
# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""Writes protocol/vectors/: frames.json, references.json, hmac.json and
discovery.json, from the reference implementation in tsm_protocol.py and the
inputs written below (no randomness: every byte is derived from a label).

    protocol/tool/gen_vectors.py

Run by hand after changing the document; check_protocol.py re-checks the
files. The values are demo data under demo keys; no real secret is in them.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import pathlib

import tsm_protocol as tp

VECTORS = pathlib.Path(__file__).resolve().parent.parent / 'vectors'


def derive(label: str, n: int = 32) -> bytes:
    out = b''
    block = 0
    while len(out) < n:
        out += hashlib.sha256(f'tsm protocol vector {label} {block}'.encode()).digest()
        block += 1
    return out[:n]


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def write(name: str, data: dict) -> None:
    (VECTORS / name).write_text(json.dumps(data, indent=1, ensure_ascii=False) + '\n')


# --------------------------------------------------------------------------
# frames.json
# --------------------------------------------------------------------------

UUID = '0f3c2a1b4d5e6f708192a3b4c5d6e7f8'
CLIENT = {'name': 'deploy.sh', 'version': '0.1.0', 'language': 'dart'}
IDENTITY = {'kind': 'script', 'exe': '/usr/bin/bash', 'interpreter': '/usr/bin/bash',
            'script': '/home/demo/deploy.sh', 'args': ['bash', 'deploy.sh'],
            'cwd': '/home/demo', 'parent': {'exe': '/usr/bin/sshd'}, 'uid': 1000}
# The signed grant of signatures.json (written by tool/vectors_dart), so the
# grant in frames.json carries signatures that verify.
GRANT = next(c['object'] for c in json.loads((VECTORS / 'signatures.json').read_text())['accepted']
             if c['name'] == 'grant')
# The code of the request a-17 on bigbeast below, and a token for it.
REFS = ['[env:prod]db.main']
CODE = tp.approval_code('bigbeast', 'a-17', IDENTITY, REFS)
TOKEN_KEY = derive('approval token key mbp bigbeast')
TOKEN = tp.code_token(TOKEN_KEY, 'bigbeast', CODE, 'once')
VALUE = {'value': 'demo-password-1', 'encoding': 'utf8',
         'entry': {'store': 'prod', 'uuid': UUID, 'source': 'github',
                   'fetchedAt': '2026-11-13T08:59:30Z'},
         'bound': {'env': 'prod'},
         'version': {'modified': '2026-11-01T12:00:00Z', 'revision': 'b1946ac92492d2347c62'}}

FRAMES = [
    # client endpoint
    ('hello', 'client', {'op': 'hello', 'protocol': 1, 'client': CLIENT}),
    ('hello on Windows, with the token and a client token', 'client',
     {'op': 'hello', 'protocol': 1, 'client': CLIENT, 'token': b64(derive('client.token')),
      'clientToken': b64(derive('client token'))}),
    ('welcome', 'client', {'op': 'welcome', 'protocol': 1, 'service': {'version': '0.1.0'},
                           'features': [], 'host': 'bigbeast', 'platform': 'linux'}),
    ('get with qualifiers and a field', 'client',
     {'op': 'get', 'id': 1, 'ref': '[env:prod]db.main#UserName'}),
    ('get with dimensions beside the reference, no wait', 'client',
     {'op': 'get', 'id': 2, 'ref': 'db.main', 'dimensions': {'env': 'prod'}, 'field': 'UserName',
      'wait': False}),
    ('get with a timeout, asking for a client token', 'client',
     {'op': 'get', 'id': 3, 'ref': 'telegram.bot_token', 'timeoutMs': 30000,
      'wantClientToken': True}),
    ('value', 'client', {'op': 'value', 'id': 1, **VALUE}),
    ('value from the offline cache, binary, with an expiry and a client token', 'client',
     {'op': 'value', 'id': 3, 'value': b64(b'\x00\x01demo\xff'), 'encoding': 'base64',
      'entry': {'store': 'fleet', 'uuid': UUID, 'source': 'cache',
                'fetchedAt': '2026-11-12T22:10:00Z'},
      'bound': {}, 'version': {'modified': '2026-10-01T00:00:00Z', 'revision': '9e107d9d372bb682'},
      'expires': '2027-01-01T00:00:00Z', 'clientToken': b64(derive('client token'))}),
    ('getMany', 'client', {'op': 'getMany', 'id': 4,
                           'refs': [{'ref': 'db.main'}, {'ref': 'db.main', 'field': 'UserName'},
                                    {'ref': 'telegram.bot_token'}],
                           'wait': True, 'timeoutMs': 60000}),
    ('values: a value and an error in request order', 'client',
     {'op': 'values', 'id': 4,
      'results': [{'op': 'value', **VALUE},
                  {'op': 'error', 'kind': 'not_found', 'message': 'no entry for telegram.bot_token',
                   'details': {'dimensions': {'env': 'prod', 'host': 'bigbeast'}}}]}),
    ('progress: waiting for an unlock', 'client', {'op': 'progress', 'id': 1, 'pending': 'unlock'}),
    ('progress: waiting for approval, with an approval code', 'client',
     {'op': 'progress', 'id': 4, 'pending': 'approval', 'approvalCode': CODE}),
    ('error: not_found naming the dimensions', 'client',
     {'op': 'error', 'id': 1, 'kind': 'not_found', 'message': 'no candidate for db.main',
      'details': {'dimensions': {'env': 'staging'}}}),
    ('error: ambiguous naming the candidates', 'client',
     {'op': 'error', 'id': 2, 'kind': 'ambiguous', 'message': 'two candidates rank equal',
      'details': {'candidates': [
          {'store': 'dev', 'path': 'Db/Main', 'uuid': UUID},
          {'store': 'dev', 'path': 'Legacy/Db', 'uuid': '1' * 32}]}}),
    ('error: denied, no approver', 'client',
     {'op': 'error', 'id': 3, 'kind': 'denied', 'message': 'no approver answered',
      'details': {'reason': 'no_approver'}}),
    ('error: rate_limited', 'client',
     {'op': 'error', 'id': 5, 'kind': 'rate_limited', 'message': 'slow down',
      'details': {'retryAfterMs': 10000}}),
    ('error: malformed reference', 'client',
     {'op': 'error', 'id': 6, 'kind': 'malformed', 'message': 'empty segment',
      'details': {'reason': 'empty_segment'}}),
    ('error without an id: unsupported protocol, then the connection closes', 'client',
     {'op': 'error', 'kind': 'unsupported', 'message': 'protocol 2 is not spoken here',
      'details': {'protocols': [1]}}),
    ('error: unknown op, the connection stays open', 'client',
     {'op': 'error', 'id': 7, 'kind': 'unsupported', 'message': 'unknown op',
      'details': {'op': 'getEverything'}}),
    ('getFile (phase B)', 'client', {'op': 'getFile', 'id': 8,
                                     'ref': 'fleet/Ssh/bigbeast#attachment%3Aid_ed25519'}),
    ('file (phase B)', 'client', {'op': 'file', 'id': 8, 'name': 'id_ed25519', 'size': 6}),
    ('end (phase B)', 'client', {'op': 'end', 'id': 8,
                                 'sha256': hashlib.sha256(b'demo-k').hexdigest()}),
    ('match (phase B)', 'client', {'op': 'match', 'id': 9, 'url': 'https://example.org/login'}),
    ('matches (phase B)', 'client',
     {'op': 'matches', 'id': 9, 'candidates': [
         {'entryId': f'fleet/~{UUID}', 'title': 'Example', 'userName': 'demo',
          'matchedUrl': 'https://example.org', 'hasTotp': True}]}),
    ('matches across realms (realms)', 'client',
     {'op': 'matches', 'id': 9, 'candidates': [
         {'entryId': f'fleet/~{UUID}', 'title': 'Example', 'userName': 'demo',
          'matchedUrl': 'https://example.org', 'hasTotp': True, 'realm': 'default'},
         {'entryId': 'work:team/~00112233445566778899aabbccddeeff', 'title': 'Work',
          'userName': 'demo-work', 'matchedUrl': 'https://example.org', 'hasTotp': False,
          'realm': 'work'}]}),
    ('propose (phase B)', 'client', {'op': 'propose', 'id': 10, 'url': 'https://example.org',
                                     'userName': 'demo', 'password': 'demo-password-2'}),
    ('accepted (phase B)', 'client', {'op': 'accepted', 'id': 10}),
    ('match of a file (fileKeys)', 'client',
     {'op': 'match', 'id': 9, 'fileKey': 'tom-file:sha256:' + hashlib.sha256(b'demo-file').hexdigest(),
      'pick': True}),
    ('propose of a file password (fileKeys)', 'client',
     {'op': 'propose', 'id': 10, 'fileKey': 'tom-file:sha256:' + hashlib.sha256(b'demo-file').hexdigest(),
      'title': 'report.docx', 'password': 'demo-password-3', 'toModify': True}),
    ('rekeyFile (fileKeys)', 'client',
     {'op': 'rekeyFile', 'id': 13, 'fromKey': 'tom-file:sha256:' + hashlib.sha256(b'demo-file').hexdigest(),
      'toKey': 'tom-file:sha256:' + hashlib.sha256(b'demo-file-2').hexdigest()}),
    ('rekeyed (fileKeys)', 'client', {'op': 'rekeyed', 'id': 13, 'entries': 1}),
    ('generate (generate)', 'client',
     {'op': 'generate', 'id': 14, 'ref': 'deploy/Signing/Release key', 'kind': 'ed25519',
      'dimensions': {'env': 'prod'}, 'purpose': 'demo: the release signing key'}),
    ('entry.request (requests)', 'client',
     {'op': 'entry.request', 'id': 15, 'ref': 'deploy/Publish/Play',
      'fields': [{'name': 'service-account.json', 'kind': 'file', 'label': 'Play service account',
                  'hint': 'Play Console > Setup > API access'}],
      'purpose': 'demo: the Play upload'}),
    ('entry.requested (requests)', 'client',
     {'op': 'entry.requested', 'id': 15, 'ref': 'deploy/Publish/Play', 'store': 'deploy',
      'uuid': '00112233445566778899aabbccddeeff',
      'link': 'tsm-entry:deploy/~00112233445566778899aabbccddeeff', 'existed': False}),
    ('entry.state (requests)', 'client', {'op': 'entry.state', 'id': 16, 'ref': 'deploy/Publish/Play'}),
    ('entry.fields (requests)', 'client',
     {'op': 'entry.fields', 'id': 16, 'ref': 'deploy/Publish/Play', 'store': 'deploy',
      'uuid': '00112233445566778899aabbccddeeff', 'fields': {'service-account.json': 'empty'},
      'requested': {'program': '/usr/local/bin/deploykit', 'client': 'deploykit',
                    'purpose': 'demo: the Play upload', 'at': '2027-01-02T10:00:00.000Z'}}),
    ('fingerprint (fingerprints)', 'client',
     {'op': 'fingerprint', 'id': 17, 'refs': [{'ref': 'shop/Db/Main'}],
      'context': 'deploy:shop/prod', 'purpose': 'demo: drift of the prod copy'}),
    ('fingerprints (fingerprints)', 'client',
     {'op': 'fingerprints', 'id': 17, 'context': 'deploy:shop/prod', 'results': [
         {'op': 'fingerprint', 'ref': 'shop/Db/Main',
          'fingerprint': 'tsmfp1:63c63c0ae49a960198003483950184111e8950c69c5e8859f4b34b0cf19452bc',
          'entry': {'store': 'shop', 'uuid': '00112233445566778899aabbccddeeff'},
          'version': {'modified': '2027-01-02T10:00:00.000Z', 'revision': 'r1'}}]}),
    ('fingerprint.compare (fingerprints)', 'client',
     {'op': 'fingerprint.compare', 'id': 18, 'ref': 'shop/Db/Main',
      'context': 'deploy:shop/prod', 'candidate': 'demo-db-pw'}),
    ('fingerprint.compared (fingerprints)', 'client',
     {'op': 'fingerprint.compared', 'id': 18, 'ref': 'shop/Db/Main', 'same': True,
      'fingerprint': 'tsmfp1:63c63c0ae49a960198003483950184111e8950c69c5e8859f4b34b0cf19452bc',
      'entry': {'store': 'shop', 'uuid': '00112233445566778899aabbccddeeff'},
      'version': {'modified': '2027-01-02T10:00:00.000Z', 'revision': 'r1'}}),
    ('config.get (config)', 'client',
     {'op': 'config.get', 'id': 19, 'ref': 'shop/Publishing/Publisher'}),
    ('config (config)', 'client',
     {'op': 'config', 'id': 19, 'ref': 'shop/Publishing/Publisher', 'store': 'shop',
      'uuid': '00112233445566778899aabbccddeeff',
      'fields': {'name': 'Demo Publisher', 'reverseDns': 'org.example', 'npmScope': '@demo'},
      'version': {'modified': '2027-01-02T10:00:00.000Z', 'revision': 'r1'}}),
    ('vaults.list (vaults)', 'client', {'op': 'vaults.list', 'id': 20}),
    ('vaults (vaults)', 'client',
     {'op': 'vaults', 'id': 20, 'items': [
         {'store': 'shop-dev', 'kind': 'development', 'dimensions': {},
          'securityProfile': 'production'},
         {'store': 'shop-prod', 'kind': 'system', 'dimensions': {'env': ['prod']},
          'securityProfile': 'production'}]}),
    ('generated (generate)', 'client',
     {'op': 'generated', 'id': 14, 'ref': '[env:prod]deploy/Signing/Release key',
      'store': 'deploy', 'uuid': '00112233445566778899aabbccddeeff', 'replaced': False,
      'public': {'format': 'spki-pem', 'value':
                 '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAZGVtby1wdWJsaWMta2V5LWZvci12ZWN0b3JzISE=\n'
                 '-----END PUBLIC KEY-----\n'}}),
    ('passkeys (phase C)', 'client', {'op': 'passkeys', 'id': 11, 'url': 'https://example.org/login',
                                      'rpId': 'example.org'}),
    ('passkeyCandidates (phase C)', 'client',
     {'op': 'passkeyCandidates', 'id': 11, 'candidates': [
         {'entryId': 'demo/~00112233445566778899aabbccddeeff', 'title': 'Example',
          'userName': 'demo-user', 'credentialId': 'ZGVtby1jcmVkZW50aWFs'}]}),
    ('passkeyCandidates across realms (realms)', 'client',
     {'op': 'passkeyCandidates', 'id': 11, 'candidates': [
         {'entryId': 'work:demo/~00112233445566778899aabbccddeeff', 'title': 'Example',
          'userName': 'demo-user', 'credentialId': 'ZGVtby1jcmVkZW50aWFs', 'realm': 'work'}]}),
    ('passkeyGet (phase C)', 'client',
     {'op': 'passkeyGet', 'id': 12, 'url': 'https://example.org/login', 'rpId': 'example.org',
      'entryId': 'demo/~00112233445566778899aabbccddeeff',
      'clientDataHash': 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8'}),
    ('passkeyAssertion (phase C)', 'client',
     {'op': 'passkeyAssertion', 'id': 12, 'credentialId': 'ZGVtby1jcmVkZW50aWFs',
      'authenticatorData': 'ZGVtby1hdXRoZW50aWNhdG9yLWRhdGE', 'signature': 'ZGVtby1zaWduYXR1cmU',
      'userHandle': 'ZGVtby11c2Vy'}),
    ('passkeyCreate (phase C)', 'client',
     {'op': 'passkeyCreate', 'id': 13, 'url': 'https://example.org/signup', 'rpId': 'example.org',
      'userId': 'ZGVtby11c2Vy', 'userName': 'demo-user', 'algorithms': [-7, -257]}),
    ('passkeyCreated (phase C)', 'client',
     {'op': 'passkeyCreated', 'id': 13, 'credentialId': 'ZGVtby1jcmVkZW50aWFs',
      'authenticatorData': 'ZGVtby1hdXRoZW50aWNhdG9yLWRhdGE',
      'attestationObject': 'ZGVtby1hdHRlc3RhdGlvbg', 'publicKey': 'ZGVtby1wdWJsaWMta2V5',
      'publicKeyAlgorithm': -7}),
    ('profile.resolve (phase D)', 'client',
     {'op': 'profile.resolve', 'id': 14, 'profile': 'fleet/Profiles/Web',
      'dims': {'env': 'prod'}}),
    ('profile.plan (phase D)', 'client',
     {'op': 'profile.plan', 'id': 14, 'profile': 'fleet/Profiles/Web',
      'dimensions': {'env': 'prod'}, 'description': 'the demo web shop',
      'variables': [{'name': 'DB_PASSWORD', 'reference': 'fleet/Db', 'delivery': 'pipe',
                     'profile': 'fleet/Profiles/Web',
                     'entry': {'store': 'fleet', 'path': 'Db',
                               'uuid': '00000000-0000-4000-8000-000000000001'},
                     'bound': {'env': 'prod'}}],
      'entry': {'store': 'fleet', 'path': 'Profiles/Web',
                'uuid': '00000000-0000-4000-8000-000000000002', 'bound': {}},
      'digest': '0' * 64}),
    # admin endpoint
    ('challenge', 'admin', {'op': 'challenge', 'serviceNonce': b64(derive('service nonce')),
                            'serviceStart': 1794560400000, 'protocol': 1,
                            'service': {'version': '0.1.0'}}),
    ('auth', 'admin', {'op': 'auth', 'adminNonce': b64(derive('admin nonce')),
                       'mac': None, 'client': {'name': 'tom_secrets_app', 'version': '0.1.0',
                                               'language': 'dart'}}),
    ('authed', 'admin', {'op': 'authed', 'mac2': None}),
    # The identity exchange (section 6.1) and the sealed claim (6.2): demo
    # bytes of the real lengths, no valid keys or signatures.
    ('identify', 'admin', {'op': 'identify', 'clientNonce': b64(derive('client nonce'))}),
    ('identity', 'admin', {'op': 'identity',
                           'publicKey': b64(derive('demo identity key', 1984)),
                           'oneTimeKey': b64(derive('demo one-time key', 1216)),
                           'signature': b64(derive('demo identity signature', 3373))}),
    ('claim', 'admin', {'op': 'claim',
                        'sealed': {'kem': b64(derive('demo kem ciphertext', 1120)),
                                   'nonce': b64(derive('demo claim nonce', 12)),
                                   'ciphertext': b64(derive('demo sealed claim', 60))},
                        'client': {'name': 'tsm', 'version': '0.1.0', 'language': 'dart'}}),
    ('claimed', 'admin', {'op': 'claimed', 'adminKey': b64(derive('new admin key'))}),
    ('unlock', 'admin', {'op': 'unlock', 'id': 1, 'password': 'demo master password',
                         'keyFile': b64(derive('demo key file', 64))}),
    ('unlock with a sealed bundle (phase B)', 'admin',
     {'op': 'unlock', 'id': 2, 'vault': 'primary',
      'bundle': {'nonce': b64(derive('bundle nonce', 12)), 'ciphertext': b64(derive('bundle', 80))}}),
    ('unlockStore', 'admin', {'op': 'unlockStore', 'id': 3, 'store': 'prod',
                              'password': 'demo store password'}),
    ('ok', 'admin', {'op': 'ok', 'id': 1}),
    ('lock', 'admin', {'op': 'lock', 'id': 4}),
    ('lock completely', 'admin', {'op': 'lock', 'id': 4, 'completely': True}),
    ('unlock with the quick unlock\'s PIN', 'admin',
     {'op': 'unlock', 'id': 2, 'pin': {'nonce': b64(derive('pin nonce', 12)), 'ciphertext': b64(derive('sealed pin', 22))}}),
    ('unlock with the quick unlock\'s token', 'admin',
     {'op': 'unlock', 'id': 2, 'quick': {'nonce': b64(derive('quick nonce', 12)), 'ciphertext': b64(derive('sealed token', 48))}}),
    ('quickUnlock.set', 'admin',
     {'op': 'quickUnlock.set', 'id': 41, 'pin': {'nonce': b64(derive('pin nonce', 12)), 'ciphertext': b64(derive('sealed pin', 22))}}),
    ('quickUnlock.token', 'admin', {'op': 'quickUnlock.token', 'id': 42}),
    ('quickToken', 'admin',
     {'op': 'quickToken', 'id': 42, 'token': {'nonce': b64(derive('token nonce', 12)), 'ciphertext': b64(derive('sealed token', 48))}}),
    ('quickUnlock.remove', 'admin', {'op': 'quickUnlock.remove', 'id': 43, 'pin': True}),
    ('shutdown', 'admin', {'op': 'shutdown', 'id': 5}),
    ('status', 'admin', {'op': 'status', 'id': 6}),
    ('statusReport', 'admin',
     {'op': 'statusReport', 'id': 6, 'locked': False, 'lockMode': 'a', 'protocol': 1,
      'service': {'version': '0.1.0', 'start': 1794560400000}, 'mode': 'primary',
      'quickUnlock': {'pin': True, 'pinArmed': True, 'token': False, 'attemptsLeft': 5,
                      'until': '2026-11-20T08:00:00Z'},
      'stores': [{'name': 'fleet', 'state': 'current', 'source': 'github',
                  'fetchedAt': '2026-11-13T08:59:30Z', 'notPushed': 0},
                 {'name': 'prod', 'state': 'offline', 'source': 'cache',
                  'fetchedAt': '2026-11-12T22:10:00Z', 'notPushed': 1},
                 {'name': 'local', 'state': 'current', 'source': 'file',
                  'fetchedAt': '2026-11-13T08:59:31Z', 'notPushed': 0}],
      'admins': 1, 'hardening': {'noCoreDumps': True, 'notDumpable': True},
      'expiring': [{'kind': 'github_token', 'key': 'github-token:al-the-bear/demo-vaults',
                    'expiresAt': '2026-11-20T09:00:00Z', 'daysLeft': 6},
                   {'kind': 'vault_keys', 'key': 'vault-keys:prod', 'vault': 'prod',
                    'expiresAt': '2026-12-01T00:00:00Z', 'daysLeft': 17},
                   {'kind': 'link_key', 'key': 'link-key:bigbeast',
                    'expiresAt': '2026-12-10T09:00:00Z', 'daysLeft': 26}]}),
    ('reload', 'admin', {'op': 'reload', 'id': 7}),
    ('approvals.list', 'admin', {'op': 'approvals.list', 'id': 31}),
    ('approvalList', 'admin',
     {'op': 'approvalList', 'id': 31, 'approvals': [
         {'approvalId': 'a-17', 'host': 'bigbeast',
          'identity': {'kind': 'exe', 'exe': '/usr/bin/deploy', 'args': ['--prod'],
                       'cwd': '/srv/app', 'uid': 1000},
          'refs': ['telegram/bot_token'], 'approvalCode': 'K7Q-4M2'},
         {'approvalId': 'a-18', 'host': 'bigbeast',
          'identity': {'kind': 'exe', 'exe': '/usr/bin/backup', 'args': [],
                       'cwd': '/srv/app', 'uid': 1000},
          'refs': ['prod/db'], 'approvalCode': 'M3PW7TQ2KD', 'route': 'no_route'}]}),
    ('approvals.watch', 'admin',
     {'op': 'approvals.watch', 'id': 41, 'host': 'bigbeast'}),
    ('watchedApprovals', 'admin',
     {'op': 'watchedApprovals', 'id': 41, 'host': 'bigbeast',
      'published': '2026-12-04T10:00:05Z', 'requests': [
          {'approvalId': 'a-17', 'approvalCode': 'K7QX2MBR4D',
           'since': '2026-12-04T10:00:00Z', 'expires': '2026-12-04T10:15:00Z',
           'identity': {'kind': 'exe', 'exe': '/usr/bin/deploy', 'args': ['--prod'],
                        'cwd': '/srv/app', 'uid': 1000},
           'refs': ['telegram/bot_token']}]}),
    ('approvals.watch.answer', 'admin',
     {'op': 'approvals.watch.answer', 'id': 42, 'host': 'bigbeast',
      'approvalId': 'a-17', 'decision': 'always', 'secret': 'ref', 'pin': 'hash'}),
    ('sync.plan', 'admin',
     {'op': 'sync.plan', 'id': 43, 'to': 'kubernetes', 'cluster': 'prod-eu',
      'namespaces': ['apps'], 'have': {'apps/db': '2026-12-20T09:00:00.000Z'}}),
    ('syncPlan', 'admin',
     {'op': 'syncPlan', 'id': 43, 'cluster': 'prod-eu', 'secrets': [
         {'namespace': 'apps', 'name': 'api-token', 'reference': 'team/Api/Token',
          'version': '2026-12-24T10:00:00.000Z',
          'data': {'value': {'value': 'demo-api-token', 'encoding': 'utf8'}}},
         {'namespace': 'apps', 'name': 'db', 'reference': 'dev/Db/Main',
          'version': '2026-12-20T09:00:00.000Z', 'unchanged': True}],
      'refused': [{'reference': 'team/Db/Main', 'reason': 'production',
                   'target': 'apps/db-prod'}]}),
    ('sync.plan to a cloud store (L-D)', 'admin',
     {'op': 'sync.plan', 'id': 44, 'to': 'aws-secrets-manager', 'name': 'prod',
      'have': {'prod/web/db-password': '2026-12-20T09:00:00.000Z'}}),
    ('syncPlan of a cloud store (L-D)', 'admin',
     {'op': 'syncPlan', 'id': 44, 'name': 'prod', 'secrets': [
         {'name': 'prod/web/api-token', 'reference': 'team/Api/Token',
          'version': '2026-12-24T10:00:00.000Z', 'single': True,
          'data': {'value': {'value': 'demo-api-token', 'encoding': 'utf8'}}},
         {'name': 'prod/web/db-password', 'reference': 'dev/Db/Main',
          'version': '2026-12-20T09:00:00.000Z', 'single': True, 'unchanged': True}],
      'refused': []}),
    ('keys', 'admin', {'op': 'keys', 'id': 32}),
    ('keyList', 'admin',
     {'op': 'keyList', 'id': 32, 'keys': [
         {'kind': 'github_token', 'key': 'github-token:al-the-bear/demo-vaults',
          'expiresAt': '2026-11-20T09:00:00Z', 'daysLeft': 6, 'reminding': True},
         {'kind': 'approver_key', 'key': 'approver-key:bigbeast',
          'expiresAt': '2028-11-13T09:00:00Z', 'daysLeft': 730, 'reminding': False}]}),
    ('compact', 'admin', {'op': 'compact', 'id': 33, 'repository': 'al-the-bear/demo-vaults'}),
    ('compact after a key change', 'admin',
     {'op': 'compact', 'id': 41, 'repository': 'al-the-bear/demo-vaults', 'retentionDays': 0}),
    ('compacted', 'admin',
     {'op': 'compacted', 'id': 33, 'repository': 'al-the-bear/demo-vaults', 'compacted': True,
      'oldHead': '9f2c1e0b7a6d5c4b3a291807f6e5d4c3b2a19087',
      'newHead': '0a1b2c3d4e5f60718293a4b5c6d7e8f901234567', 'kept': 2}),
    ('error: reload offline', 'admin',
     {'op': 'error', 'id': 7, 'kind': 'offline', 'message': 'GitHub unreachable',
      'details': {'stores': ['fleet', 'prod']}}),
    ('vaultKeys', 'admin', {'op': 'vaultKeys', 'id': 8}),
    ('statusReport of a server in server mode (phase C)', 'admin',
     {'op': 'statusReport', 'id': 256, 'locked': False, 'lockMode': 'a', 'protocol': 1,
      'service': {'version': '0.61.0', 'start': 1796630400000}, 'mode': 'server',
      'hostKeys': {'locator': 'github:al-the-bear/demo-servers/hosts/bigbeast.tsmx',
                   'state': 'current', 'version': 7, 'writer': 'mbp'},
      'control': {'location': 'github:al-the-bear/demo-servers', 'layout': 'per_server',
                  'readOnly': True, 'routes': ['link', 'relay'],
                  'token': {'repositories': ['al-the-bear/demo-servers'], 'readOnly': True,
                            'expires': '2027-06-01T00:00:00Z'}},
      'securityProfile': {'profile': 'dev-server', 'approver': 'mbp',
                          'set': '2026-12-05T10:00:00Z',
                          'ignored': ['security.ageReminders']},
      'audit': {'seq': 42, 'signedSeq': 40, 'acked': 38,
                'signedAt': '2026-12-06T09:00:00Z'},
      'quickUnlock': {'pin': False, 'pinArmed': False, 'token': False, 'attemptsLeft': 0},
      'identity': {'fingerprint': '7' * 64, 'words': 'demo words of the service',
                   'since': '2026-11-20T08:00:00Z', 'kept': 'system'},
      'stores': [{'name': 'fleet', 'state': 'rolled_back', 'source': 'github',
                  'fetchedAt': '2026-12-06T08:59:30Z', 'notPushed': 0,
                  'rollback': {'known': 12, 'found': 9}}],
      'slotKey': b64(derive('demo slot public key', 32)), 'slotKeyId': '0f1e2d3c4b5a6978',
      'admins': 1, 'hardening': {'noCoreDumps': True, 'notDumpable': True,
                                 'privateFiles': True, 'memoryLocked': False},
      'hardeningWarnings': [{'kind': 'memory_lock', 'message': 'memory not locked: '
                             'LimitMEMLOCK=infinity', 'limit': 8388608},
                            {'kind': 'swap', 'message': 'swap not known to be encrypted',
                             'areas': ['/swap.img']}]}),
    ('vaultKeySet', 'admin', {'op': 'vaultKeySet', 'id': 8, 'stores': [
        {'store': 'primary', 'location': 'file:/home/demo/.tsm/primary.kdbx',
         'keys': {'password': 'demo-master-password'}},
        {'store': 'fleet', 'location': 'github:al-the-bear/demo-vault/fleet.tsmx',
         'keys': {'password': 'demo-fleet-password', 'keyFile': b64(derive('key file', 32)),
                  'outerKey': b64(derive('outer key', 32))}}]}),
    ('vaultFile', 'admin', {'op': 'vaultFile', 'id': 34, 'store': 'fleet'}),
    ('settings.get', 'admin', {'op': 'settings.get', 'id': 37}),
    ('deviceSettings', 'admin', {'op': 'deviceSettings', 'id': 37, 'cliApprovals': False,
                                 'stores': ['primary', 'fleet'],
                                 'device': {'serviceLock': {'mode': 'idle', 'idleSeconds': 1800,
                                                            'lockOnSleep': False},
                                            'refreshMinutes': 5, 'offlineCache': True,
                                            'keyExpiryWarningDays': 14,
                                            'approvalTimeoutSeconds': 60,
                                            'codeTimeoutSeconds': 300}}),
    ('settings.set', 'admin', {'op': 'settings.set', 'id': 38,
                               'device': {'serviceLock': {'mode': 'never', 'idleSeconds': 1800},
                                          'refreshMinutes': 10, 'servedStores': ['fleet'],
                                          'defaultEnvironment': 'prod'}}),
    ('ok of settings.set', 'admin', {'op': 'ok', 'id': 38,
                                     'nextUnlock': ['servedStores', 'defaultEnvironment']}),
    ('settings.set from tsm, with the master password', 'admin',
     {'op': 'settings.set', 'id': 190, 'device': {'refreshMinutes': 15},
      'password': {'nonce': b64(derive('password nonce', 12)),
                   'ciphertext': b64(derive('sealed password', 31))}}),
    ('link.settings.get', 'admin', {'op': 'link.settings.get', 'id': 191, 'host': 'bigbeast'}),
    ('deviceSettings of a paired host', 'admin',
     {'op': 'deviceSettings', 'id': 191, 'host': 'bigbeast', 'cliApprovals': False,
      'stores': ['primary', 'fleet'],
      'device': {'serviceLock': {'mode': 'idle', 'idleSeconds': 1800}, 'refreshMinutes': 5}}),
    ('link.settings.set', 'admin', {'op': 'link.settings.set', 'id': 192, 'host': 'bigbeast',
                                    'device': {'refreshMinutes': 10,
                                               'servedStores': ['fleet']}}),
    ('error of link.settings.set: a store the host does not serve', 'admin',
     {'op': 'error', 'id': 192, 'kind': 'not_found',
      'message': 'the primary vault lists no store nowhere (it lists primary, fleet)',
      'details': {'host': 'bigbeast', 'reason': 'store'}}),
    ('vaultKeys of a vault not served', 'admin',
     {'op': 'vaultKeys', 'id': 35, 'stores': ['prod']}),
    ('vaultKeySet of a vault not served', 'admin', {'op': 'vaultKeySet', 'id': 35, 'stores': [
        {'store': 'prod', 'location': 'github:al-the-bear/demo-vault/prod.kdbx', 'served': False,
         'keys': {'password': 'demo-prod-password'}}],
        'unserved': [{'store': 'prod', 'location': 'github:al-the-bear/demo-vault/prod.kdbx'}]}),
    ('vaultFileData of a vault not served', 'admin',
     {'op': 'vaultFileData', 'id': 36, 'store': 'prod',
      'location': 'github:al-the-bear/demo-vault/prod.kdbx', 'revision': '6e3f0c1d2b7a90418c55',
      'served': False, 'bytes': b64(derive('prod file', 96))}),
    ('vaultFileData', 'admin', {'op': 'vaultFileData', 'id': 34, 'store': 'fleet',
                                'location': 'github:al-the-bear/demo-vault/fleet.tsmx',
                                'revision': 'b1946ac92492d2347c62',
                                'bytes': b64(derive('vault file', 96))}),
    ('save', 'admin', {'op': 'save', 'id': 9, 'store': 'fleet', 'bytes': b64(derive('vault file', 96)),
                       'baseRevision': 'b1946ac92492d2347c62'}),
    ('save the primary re-keyed', 'admin',
     {'op': 'save', 'id': 40, 'store': 'primary', 'bytes': b64(derive('re-keyed primary', 96)),
      'baseRevision': 'b1946ac92492d2347c62',
      'keys': {'password': 'demo-new-master', 'keyFile': b64(derive('demo key file', 64)),
               'outerKey': b64(derive('demo repository key', 32))}}),
    ('vault.move', 'admin', {'op': 'vault.move', 'id': 44, 'store': 'fleet',
                             'location': 'github:al-the-bear/demo-vaults/fleet.kdbx.tsmx',
                             'bytes': b64(derive('moved vault', 96)),
                             'baseRevision': 'b1946ac92492d2347c62',
                             'keys': {'password': 'demo-fleet-pw',
                                      'outerKey': b64(derive('demo repository key', 32))}}),
    ('vault.relocate', 'admin', {'op': 'vault.relocate', 'id': 45, 'store': 'fleet',
                                 'location': 'tsm:https://tsm.example.org/acme/main/fleet.kdbx',
                                 'keepSource': True,
                                 'serverIdentity': b64(derive('store identity public', 1984))}),
    ('vault.mirror (phase D)', 'admin',
     {'op': 'vault.mirror', 'id': 313, 'store': 'fleet',
      'mirror': 'github:al-the-bear/demo-mirror/fleet.kdbx'}),
    ('vaultMirror (phase D)', 'admin',
     {'op': 'vaultMirror', 'id': 313, 'store': 'fleet',
      'mirror': {'locator': 'github:al-the-bear/demo-mirror/fleet.kdbx',
                 'state': 'current', 'version': 13, 'at': '2026-12-21T10:00:00Z'}}),
    ('vault.restoreFromMirror (phase D)', 'admin',
     {'op': 'vault.restoreFromMirror', 'id': 314, 'store': 'fleet'}),
    ('vaultRestored (phase D)', 'admin',
     {'op': 'vaultRestored', 'id': 314, 'store': 'fleet', 'version': 13,
      'revision': '4' * 64, 'logRestarted': True}),
    ('vault.restoreFromMirror onto another server (phase D)', 'admin',
     {'op': 'vault.restoreFromMirror', 'id': 315, 'store': 'fleet',
      'location': 'tsm:https://tsm2.example.org/acme/main/fleet.kdbx',
      'serverIdentity': 'AAAA' * 8}),
    ('vaultRestored onto another server (phase D)', 'admin',
     {'op': 'vaultRestored', 'id': 315, 'store': 'fleet', 'version': 13,
      'revision': '5' * 64, 'location': 'tsm:https://tsm2.example.org/acme/main/fleet.kdbx',
      'logRestarted': True}),
    ('vault.dropCopy', 'admin', {'op': 'vault.dropCopy', 'id': 46,
                                 'location': 'github:al-the-bear/demo-vaults/fleet.kdbx'}),
    ('serverRealm.list', 'admin', {'op': 'serverRealm.list', 'id': 47,
                                   'server': 'https://tsm.example.org', 'client': 'acme',
                                   'serverIdentity': b64(derive('store identity public', 1984))}),
    ('serverRealm.keys', 'admin', {'op': 'serverRealm.keys', 'id': 4701,
                                   'server': 'https://tsm.example.org', 'client': 'acme',
                                   'serverIdentity': b64(derive('store identity public', 1984)),
                                   'request': {'op': 'key.grant.set', 'key': 'main/uam/tenant-key',
                                               'principal': 'uam',
                                               'ops': ['decrypt', 'encrypt', 'read']}}),
    ('serverRealm.create', 'admin', {'op': 'serverRealm.create', 'id': 48,
                                     'server': 'https://tsm.example.org', 'client': 'acme',
                                     'serverIdentity': b64(derive('store identity public', 1984)),
                                     'realm': 'web', 'storage': 'github',
                                     'repository': 'acme-demo/server-vaults',
                                     'token': 'github_pat_demo0000000000000000'}),
    ('serverRealm.adopt', 'admin', {'op': 'serverRealm.adopt', 'id': 49,
                                    'server': 'https://tsm.example.org', 'client': 'acme',
                                    'serverIdentity': b64(derive('store identity public', 1984)),
                                    'realm': 'home', 'token': 'github_pat_demo0000000000000000'}),
    ('serverRealm.adopt in a further realm', 'admin',
     {'op': 'serverRealm.adopt', 'id': 313, 'server': 'https://tsm.example.org',
      'client': 'acme', 'realm': 'team-home', 'deviceRealm': 'work',
      'token': 'github_pat_demo0000000000000000'}),
    ('serverRealm.adopted', 'admin', {'op': 'serverRealm.adopted', 'id': 314,
                                      'realm': 'work'}),
    ('ok of serverRealm.adopted', 'admin',
     {'op': 'ok', 'id': 314,
      'adopted': [{'repository': 'acme-demo/vaults', 'server': 'https://tsm.example.org',
                   'client': 'acme', 'realm': 'home', 'adopted': '2026-12-27T10:00:00Z',
                   'primary': True, 'serverOnly': False, 'viaServer': True,
                   'parallelAccess': True,
                   'devices': [{'device': 'mbp', 'platform': 'macos', 'self': True,
                                'state': 'server'},
                               {'device': 'bigbeast', 'platform': 'linux',
                                'state': 'direct'},
                               {'device': 'demo-phone', 'state': 'unknown'}]}],
      'candidates': ['acme-demo/shared']}),
    ('serverRealm.useServer', 'admin', {'op': 'serverRealm.useServer', 'id': 50, 'on': True}),
    ('serverRealm.serverOnly', 'admin', {'op': 'serverRealm.serverOnly', 'id': 51,
                                         'repository': 'acme-demo/vaults', 'on': True}),
    ('serverRealm.migrate', 'admin', {'op': 'serverRealm.migrate', 'id': 52,
                                      'server': 'https://tsm.example.org', 'client': 'acme',
                                      'serverIdentity': b64(derive('store identity public', 1984)),
                                      'realm': 'home', 'storage': 'local', 'dryRun': True}),
    ('vault.remove', 'admin', {'op': 'vault.remove', 'id': 64, 'store': 'archive',
                               'keepKeys': False, 'deleteFile': True, 'cutHistory': True}),
    ('vaultRemoved', 'admin', {'op': 'vaultRemoved', 'id': 64, 'store': 'archive',
                               'location': 'github:al-the-bear/demo-vaults/archive.kdbx',
                               'historyCut': True}),
    ('vault.add', 'admin', {'op': 'vault.add', 'id': 65, 'store': 'archive',
                            'location': 'github:al-the-bear/demo-vaults/archive.kdbx'}),
    ('vault.candidates', 'admin', {'op': 'vault.candidates', 'id': 66}),
    ('vaultCandidates', 'admin',
     {'op': 'vaultCandidates', 'id': 66,
      'vaults': [{'location': 'github:al-the-bear/demo-vaults/archive.kdbx',
                  'name': 'archive', 'keysKept': True}],
      'unreachable': []}),
    ('vault.create', 'admin', {'op': 'vault.create', 'id': 60, 'store': 'ops',
                               'location': 'github:al-the-bear/demo-vaults/ops.kdbx',
                               'bytes': b64(derive('new vault', 96)),
                               'keys': {'password': 'demo-ops-pw',
                                        'keyFile': b64(derive('demo key file', 64))},
                               'keysDue': '2028-11-17T00:00:00Z'}),
    ('vault.create of a shared vault', 'admin',
     {'op': 'vault.create', 'id': 61, 'store': 'team',
      'location': 'github:al-the-bear/demo-team/team.kdbx',
      'bytes': b64(derive('new shared vault', 96)),
      'keys': {'keyFile': b64(derive('demo shared key file', 64))},
      'recipients': b64(derive('demo recipients file', 120)),
      'keysDue': '2027-11-19T00:00:00Z'}),
    ('save of the primary re-keyed, its repository key rotated alone (two slots)', 'admin',
     {'op': 'save', 'id': 70, 'store': 'primary',
      'bytes': b64(derive('primary with two slots', 96)),
      'baseRevision': 'b1946ac92492d2347c62',
      'keys': {'password': 'demo-primary-pw',
               'outerKey': b64(derive('new repository key', 32)),
               'previousOuterKey': b64(derive('old repository key', 32))}}),
    ('save of a shared vault re-keyed, a member removed', 'admin',
     {'op': 'save', 'id': 62, 'store': 'team', 'bytes': b64(derive('re-keyed shared vault', 96)),
      'baseRevision': 'b1946ac92492d2347c62',
      'recipients': b64(derive('demo recipients file without bob', 120))}),
    ('vault.recipients', 'admin', {'op': 'vault.recipients', 'id': 63, 'store': 'team'}),
    ('vault.recipients of a vault not listed yet', 'admin',
     {'op': 'vault.recipients', 'id': 64,
      'location': 'github:al-the-bear/demo-team/team.kdbx',
      'githubToken': 'github_pat_demo_token_for_the_team_repository'}),
    ('recipientsData', 'admin', {'op': 'recipientsData', 'id': 63, 'store': 'team',
                                 'location': 'github:al-the-bear/demo-team/team.kdbx',
                                 'revision': '9d4c1b2a7e6f50318d2c4b6a8f0e1d3c5b7a9e2f',
                                 'bytes': b64(derive('demo recipients file', 120))}),
    ('vault.recipients.set', 'admin',
     {'op': 'vault.recipients.set', 'id': 65, 'store': 'team',
      'bytes': b64(derive('demo recipients file with carol', 120)),
      'baseRevision': '9d4c1b2a7e6f50318d2c4b6a8f0e1d3c5b7a9e2f'}),
    ('relay.revision', 'admin', {'op': 'relay.revision', 'id': 166, 'store': 'primary',
                                 'folder': 'relay/pair/42'}),
    ('relayRevision', 'admin', {'op': 'relayRevision', 'id': 166,
                                'revision': '0c5d2e9a8b7f61340e2d9c8b7a6f5e4d3c2b1a09'}),
    ('relay.list', 'admin', {'op': 'relay.list', 'id': 167, 'store': 'primary',
                             'folder': 'relay/pair/42'}),
    ('relayFiles', 'admin', {'op': 'relayFiles', 'id': 167, 'files': {
        'offer': '7e1b0c9d8a2f3e4d5c6b7a8f9e0d1c2b3a4f5e6d',
        'h-0001': '1f2e3d4c5b6a79880a9b8c7d6e5f4a3b2c1d0e9f'}}),
    ('relay.read', 'admin', {'op': 'relay.read', 'id': 168, 'store': 'primary',
                             'path': 'relay/pair/42/h-0001'}),
    ('relayFile', 'admin', {'op': 'relayFile', 'id': 168,
                            'bytes': b64(derive('demo pairing frame', 48))}),
    ('relay.create', 'admin', {'op': 'relay.create', 'id': 169, 'store': 'primary',
                               'path': 'relay/pair/42/j-0001',
                               'bytes': b64(derive('demo pairing frame', 48)),
                               'message': 'tsm: pairing 42, frame 1'}),
    ('relay.deleteFolder', 'admin', {'op': 'relay.deleteFolder', 'id': 170,
                                     'store': 'primary', 'folder': 'relay/pair/42'}),
    ('relay.deleteFile', 'admin', {'op': 'relay.deleteFile', 'id': 171, 'store': 'primary',
                                   'path': 'relay/pair/42/h-end'}),
    ('keychain.take', 'admin', {'op': 'keychain.take', 'id': 251,
                                'secrets': {
                                    'tsm.key-file.0123456789abcdef':
                                        'ZGVtby1rZXktZmlsZQ==',
                                    'tsm.github-token.demo:vault':
                                        'demo-token-0123'}}),
    ('relay.token.set', 'admin', {'op': 'relay.token.set', 'id': 172,
                                  'relay': 'tsm:https://relay.example',
                                  'token': 'demo-instance-token-0123'}),
    ('relay.token.list', 'admin', {'op': 'relay.token.list', 'id': 173,
                                   'relays': ['tsm:https://relay.example']}),
    ('relayTokens', 'admin', {'op': 'relayTokens', 'id': 173,
                              'relays': {'tsm:https://relay.example': True}}),
    ('relay.put', 'admin', {'op': 'relay.put', 'id': 174,
                            'relay': 'tsm:https://relay.example',
                            'members': ['oyq3vxk2c7mz4tbd5hw6ja2nlfrsieug7ph3qwkxdmb4yc5zatno'],
                            'bytes': b64(derive('demo share package', 96))}),
    ('relayPut', 'admin', {'op': 'relayPut', 'id': 174,
                           'name': '2026-11-23-3f9a0c4b7d2e1f68.age'}),
    ('inbox.list', 'admin', {'op': 'inbox.list', 'id': 66, 'store': 'team'}),
    ('inbox', 'admin', {'op': 'inbox', 'id': 66, 'store': 'team', 'files': [
        {'member': 'oyq3vxk2c7mz4tbd5hw6ja2nlfrsieug7ph3qwkxdmb4yc5zatno',
         'name': '2026-11-20-3f9a0c4b7d2e1f68.age',
         'revision': '5b8e2d71c9a4f0368e1b7c2d9a4f6e0b3c8d1a57'}]}),
    ('inbox.read', 'admin', {'op': 'inbox.read', 'id': 67, 'store': 'team',
                             'member': 'oyq3vxk2c7mz4tbd5hw6ja2nlfrsieug7ph3qwkxdmb4yc5zatno',
                             'name': '2026-11-20-3f9a0c4b7d2e1f68.age'}),
    ('inboxFile', 'admin', {'op': 'inboxFile', 'id': 67, 'store': 'team',
                            'member': 'oyq3vxk2c7mz4tbd5hw6ja2nlfrsieug7ph3qwkxdmb4yc5zatno',
                            'name': '2026-11-20-3f9a0c4b7d2e1f68.age',
                            'revision': '5b8e2d71c9a4f0368e1b7c2d9a4f6e0b3c8d1a57',
                            'bytes': b64(derive('demo inbox package', 96))}),
    ('inbox.put', 'admin', {'op': 'inbox.put', 'id': 68, 'store': 'team',
                            'members': ['oyq3vxk2c7mz4tbd5hw6ja2nlfrsieug7ph3qwkxdmb4yc5zatno'],
                            'bytes': b64(derive('demo inbox package', 96))}),
    ('inbox.delete', 'admin', {'op': 'inbox.delete', 'id': 69, 'store': 'team', 'files': [
        {'member': 'oyq3vxk2c7mz4tbd5hw6ja2nlfrsieug7ph3qwkxdmb4yc5zatno',
         'name': '2026-10-01-00112233aabbccdd.age'}]}),
    ('pair.identity', 'admin', {'op': 'pair.identity', 'id': 45,
                                'relay': 'tsm:https://relay.example'}),
    ('pairIdentity', 'admin', {'op': 'pairIdentity', 'id': 45, 'device': 'mbp',
                               'approverKey': {'ed25519': b64(derive('demo ed25519 public', 32)),
                                               'mlDsa65': b64(derive('demo ml-dsa public', 64))},
                               'linkKey': {'x25519': b64(derive('demo x25519 public', 32)),
                                           'mlKem768': b64(derive('demo ml-kem public', 64))},
                               'linkAddress': '10.8.0.7:47731',
                               'linkRelay': 'tsm:https://relay.example',
                               'linkId': 'Zm9vYmFyYmF6cXV4MTIzNA',
                               'vaultVersions': {'9f3c1b7e2a4d4c0e8b5f6a7d8e9f0a1b': 12}}),
    ('pair.record', 'admin', {'op': 'pair.record', 'id': 46, 'device': 'bigbeast',
                              'tokenKey': b64(derive('demo token key', 32)),
                              'host': {'linkKey': {'x25519': b64(derive('demo x25519 b', 32)),
                                                   'mlKem768': b64(derive('demo ml-kem b', 64))},
                                       'address': '10.8.0.1:47731'},
                              'record': {'platform': 'linux', 'keyIds': ['0123456789abcdef']},
                              'link': {'relay': 'tsm:https://relay.example',
                                       'linkId': 'Zm9vYmFyYmF6cXV4MTIzNA'}}),
    ('pairIdentity of a server realm (phase D)', 'admin',
     {'op': 'pairIdentity', 'id': 48, 'device': 'mbp',
      'approverKey': {'ed25519': b64(derive('demo ed25519 public', 32)),
                      'mlDsa65': b64(derive('demo ml-dsa public', 64))},
      'linkKey': {'x25519': b64(derive('demo x25519 public', 32)),
                  'mlKem768': b64(derive('demo ml-kem public', 64))},
      'realm': 'c' * 26, 'realmName': 'acme',
      'serverRealm': {'address': 'https://tsm.example.org',
                      'identity': b64(derive('demo server identity', 1984)),
                      'client': 'acme', 'realm': 'main',
                      'reach': 'https://10.8.0.5:8443'},
      'vaultVersions': {}}),
    ('pair.record of a server realm (phase D)', 'admin',
     {'op': 'pair.record', 'id': 49, 'realm': 'acme', 'device': 'bigbeast',
      'tokenKey': b64(derive('demo token key', 32)),
      'host': {'linkKey': {'x25519': b64(derive('demo x25519 b', 32)),
                           'mlKem768': b64(derive('demo ml-kem b', 64))}},
      'store': {'approverKey': {'ed25519': b64(derive('demo store ed25519', 32)),
                                'mlDsa65': b64(derive('demo store ml-dsa', 64))},
                'slotKey': b64(derive('demo store slot key', 1216)),
                'admin': False}}),
    ('device.change', 'admin', {'op': 'device.change', 'id': 47, 'action': 'revoke',
                                'device': 'laptop'}),
    ('deviceChange, waiting for an approval', 'admin',
     {'op': 'deviceChange', 'id': 47, 'changeId': 'dc-Q1x2c3v4b5n6m7a8', 'state': 'pending',
      'approvers': ['bigbeast']}),
    ('device.change with the master password, no other approver', 'admin',
     {'op': 'device.change', 'id': 193, 'action': 'revoke', 'device': 'laptop',
      'password': {'nonce': b64(derive('device change nonce', 12)),
                   'ciphertext': b64(derive('sealed device change password', 31))}}),
    ('deviceChange, done', 'admin', {'op': 'deviceChange', 'id': 193,
                                     'changeId': 'dc-Z9y8x7w6v5u4t3s2', 'state': 'done',
                                     'approvers': []}),
    ('device.change.cancel', 'admin', {'op': 'device.change.cancel', 'id': 194,
                                       'changeId': 'dc-Q1x2c3v4b5n6m7a8'}),
    ('device.changes', 'admin', {'op': 'device.changes', 'id': 195}),
    ('deviceChanges', 'admin', {'op': 'deviceChanges', 'id': 195, 'changes': [
        {'id': 'dc-Q1x2c3v4b5n6m7a8', 'action': 'revoke', 'device': 'laptop',
         'preparedBy': 'mbp', 'created': '2026-11-30T12:00:00Z'}]}),
    ('devicechange.approve', 'admin', {'op': 'devicechange.approve', 'id': 196,
                                       'approvalId': 'bigbeast/dc-Q1x2c3v4b5n6m7a8',
                                       'decision': 'approve'}),
    ('devicechange_needed', 'admin', {'op': 'devicechange_needed',
                                      'approvalId': 'bigbeast/dc-Q1x2c3v4b5n6m7a8',
                                      'host': 'bigbeast',
                                      'change': {'id': 'dc-Q1x2c3v4b5n6m7a8',
                                                 'action': 'revoke', 'device': 'laptop',
                                                 'preparedBy': 'bigbeast',
                                                 'created': '2026-11-30T12:00:00Z'}}),
    ('devicechange_closed', 'admin', {'op': 'devicechange_closed',
                                      'approvalId': 'bigbeast/dc-Q1x2c3v4b5n6m7a8',
                                      'host': 'bigbeast', 'outcome': 'approved'}),
    ('device_change', 'admin', {'op': 'device_change', 'changeId': 'dc-Q1x2c3v4b5n6m7a8',
                                'action': 'revoke', 'device': 'laptop', 'state': 'done',
                                'approver': 'bigbeast', 'rewritten': ['primary', 'fleet']}),
    ('device.compromised', 'admin',
     {'op': 'device.compromised', 'id': 199, 'device': 'bigbeast', 'rotate': True,
      'mark': True,
      'password': {'nonce': b64(derive('device compromised nonce', 12)),
                   'ciphertext': b64(derive('sealed device compromised password', 31))}}),
    ('deviceCompromised', 'admin',
     {'op': 'deviceCompromised', 'id': 199, 'report': {'device': 'bigbeast', 'at': '2026-12-06T12:00:00Z', 'profile': 'production',
                'served': [{'ref': 'fleet/Ci/Deploy', 'entry': '0123456789abcdef0123456789abcdef',
                            'last': '2026-12-06T11:00:00Z', 'count': 2,
                            'programs': ['/usr/bin/deploy']}],
                'reachable': ['primary', 'team', 'fleet'], 'auditHeld': True,
                'state': 'done', 'grantsRevoked': 1,
                'rotations': ['primary', 'team', 'fleet'],
                'marked': ['fleet/Deploy'], 'githubAuth': 'token',
                'repositories': ['demo/vaults']}}),
    ('deviceCompromised, waiting for an approval', 'admin',
     {'op': 'deviceCompromised', 'id': 200, 'report': {
         'device': 'laptop', 'at': '2026-12-06T12:00:00Z', 'state': 'pending',
         'approvers': ['mbp'], 'reachable': ['primary', 'team'], 'auditHeld': False,
         'incomplete': 'this device holds no audit of laptop'}}),
    ('host.keys.get (phase C)', 'admin', {'op': 'host.keys.get', 'id': 263, 'host': 'bigbeast'}),
    ('hostKeys (phase C)', 'admin',
     {'op': 'hostKeys', 'id': 263, 'host': 'bigbeast', 'exists': True, 'version': 7,
      'writer': 'mbp', 'written': '2026-12-05T10:00:00Z',
      'vaults': [{'name': 'fleet', 'locator': 'github:al-the-bear/demo-vaults/fleet.kdbx'}],
      'approvers': ['mbp'], 'grants': 3,
      'server': {'control': 'github:al-the-bear/demo-servers', 'layout': 'per_server',
                 'readOnly': True, 'relays': ['tsm:https://relay.example'],
                 'token': {'repositories': ['al-the-bear/demo-servers'], 'readOnly': True}},
      'available': [{'name': 'fleet', 'locator': 'github:al-the-bear/demo-vaults/fleet.kdbx'},
                    {'name': 'prod', 'locator': 'github:al-the-bear/demo-vaults/prod.kdbx'}]}),
    ('host.keys.set (phase C)', 'admin',
     {'op': 'host.keys.set', 'id': 264, 'host': 'bigbeast', 'vaults': ['fleet', 'prod'],
      'readOnly': True, 'relays': ['tsm:https://relay.example']}),
    ('host.adminRisk: a server\'s admin-breach warning acknowledged', 'admin',
     {'op': 'host.adminRisk', 'id': 266, 'host': 'bigbeast',
      'adminRisk': {'acknowledged': True, 'by': 'demo@mbp', 'at': '2026-12-28T10:00:00Z',
                    'level': 'system', 'vaults': ['fleet']}}),
    ('host.serverMode (phase C)', 'admin',
     {'op': 'host.serverMode', 'id': 265, 'host': 'bigbeast', 'vaults': ['fleet'],
      'control': 'github:al-the-bear/demo-servers', 'layout': 'per_server',
      'readOnly': True}),
    ('host.control.move: a server off the primary\'s repository', 'admin',
     {'op': 'host.control.move', 'id': 268, 'host': 'bigbeast',
      'control': 'github:al-the-bear/demo-servers', 'layout': 'per_server'}),
    ('host.token.set: a server\'s own token', 'admin',
     {'op': 'host.token.set', 'id': 269, 'host': 'bigbeast',
      'token': {'nonce': b64(derive('host token nonce', 12)),
                'ciphertext': b64(derive('sealed host token', 40))}}),
    ('error: a server token that reaches the primary', 'admin',
     {'op': 'error', 'id': 269, 'kind': 'malformed',
      'message': 'the token reads the primary vault\'s repository',
      'details': {'reason': 'token', 'problem': 'token_reaches_primary',
                  'repositories': ['al-the-bear/demo-vaults']}}),
    ('error: a server token missing a repository', 'admin',
     {'op': 'error', 'id': 271, 'kind': 'malformed',
      'message': 'the token does not reach al-the-bear/demo-servers',
      'details': {'reason': 'token', 'problem': 'token_missing_repository',
                  'repositories': ['al-the-bear/demo-servers']}}),
    ('error: a read-only server\'s token that can write', 'admin',
     {'op': 'error', 'id': 272, 'kind': 'malformed',
      'message': 'the token can write, and the server is read-only',
      'details': {'reason': 'token', 'problem': 'token_writes'}}),
    ('error: a writable server\'s token that cannot write', 'admin',
     {'op': 'error', 'id': 273, 'kind': 'malformed',
      'message': 'the token cannot write',
      'details': {'reason': 'token', 'problem': 'token_cannot_write'}}),
    ('host.token.set: a check while pairing', 'admin',
     {'op': 'host.token.set', 'id': 274, 'host': 'bigbeast', 'check': True,
      'repositories': ['al-the-bear/demo-servers'], 'readOnly': True,
      'token': {'nonce': b64(derive('host token check nonce', 12)),
                'ciphertext': b64(derive('sealed checked token', 40))}}),
    ('error: a save on a read-only server', 'admin',
     {'op': 'error', 'id': 270, 'kind': 'denied',
      'message': 'this server is read-only: edit from an approving machine',
      'details': {'reason': 'read_only'}}),
    ('server.switch with tsm\'s password (phase C)', 'admin',
     {'op': 'server.switch', 'id': 266,
      'password': {'nonce': b64(derive('server switch nonce', 12)),
                   'ciphertext': b64(derive('sealed server switch password', 31))}}),
    ('device.profile (phase C)', 'admin',
     {'op': 'device.profile', 'id': 267, 'device': 'bigbeast', 'profile': 'dev-server',
      'password': {'nonce': b64(derive('device profile nonce', 12)),
                   'ciphertext': b64(derive('sealed device profile password', 31))}}),
    ('device_compromised', 'admin', {'op': 'device_compromised', 'device': 'bigbeast',
                                     'report': {'device': 'bigbeast', 'at': '2026-12-06T12:00:00Z', 'profile': 'production',
                'served': [{'ref': 'fleet/Ci/Deploy', 'entry': '0123456789abcdef0123456789abcdef',
                            'last': '2026-12-06T11:00:00Z', 'count': 2,
                            'programs': ['/usr/bin/deploy']}],
                'reachable': ['primary', 'team', 'fleet'], 'auditHeld': True,
                'state': 'done', 'grantsRevoked': 1,
                'rotations': ['primary', 'team', 'fleet'],
                'marked': ['fleet/Deploy'], 'githubAuth': 'token',
                'repositories': ['demo/vaults']}}),
    ('pair.list', 'admin', {'op': 'pair.list', 'id': 48}),
    ('pairedDevices', 'admin', {'op': 'pairedDevices', 'id': 48, 'devices': [
        {'device': 'bigbeast', 'platform': 'linux', 'paired': '2026-11-15T12:00:00Z',
         'pairedBy': 'mbp', 'keyIds': ['0123456789abcdef'], 'profile': 'production'}]}),
    ('pairedDevices with a server in server mode (phase C)', 'admin',
     {'op': 'pairedDevices', 'id': 257, 'devices': [
         {'device': 'bigbeast', 'platform': 'linux', 'paired': '2026-11-15T12:00:00Z',
          'pairedBy': 'mbp', 'keyIds': ['0123456789abcdef'], 'serverMode': True,
          'heldPrimary': '2026-12-01T10:00:00Z', 'servedVaults': ['fleet'],
          'addresses': ['10.8.0.6', '192.168.1.20'], 'addressesSeen': '2026-12-06T08:00:00Z',
          'labels': ['servers', 'eu'], 'profile': 'production'}]}),
    ('remote.pair', 'admin', {'op': 'remote.pair', 'id': 197}),
    ('remotePairing', 'admin', {'op': 'remotePairing', 'id': 197, 'code': '7-guitar-orbit',
                                'address': '10.8.0.6:47740', 'expires': '2026-12-02T12:05:00Z',
                                'identity': 'demo words of the service'}),
    ('remote.list', 'admin', {'op': 'remote.list', 'id': 198}),
    ('remoteDevices', 'admin', {'op': 'remoteDevices', 'id': 198, 'listen': '10.8.0.6:47740',
                                'address': '10.8.0.6:47740', 'devices': 1, 'paired': [
        {'device': 'mbp', 'pairedAt': '2026-12-02T12:01:00Z',
         'lastUsed': '2026-12-02T12:30:00Z'}]}),
    ('remote.revoke', 'admin', {'op': 'remote.revoke', 'id': 199, 'device': 'mbp'}),
    ('subscribe', 'admin', {'op': 'subscribe', 'id': 10}),
    ('approve', 'admin', {'op': 'approve', 'id': 11, 'approvalId': 'a-17', 'decision': 'always',
                          'secret': 'ref', 'pin': 'hash'}),
    ('approve a folder, pin relaxed', 'admin',
     {'op': 'approve', 'id': 12, 'approvalId': 'a-18', 'decision': 'folder', 'secret': 'store',
      'folder': '/home/demo/Code', 'pin': {'relaxedUntil': '2026-11-20T00:00:00Z'}}),
    ('approval.redeem', 'admin', {'op': 'approval.redeem', 'id': 13,
                                  'token': TOKEN}),
    ('approval.issue', 'admin', {'op': 'approval.issue', 'id': 14, 'host': 'bigbeast',
                                 'code': CODE, 'decision': 'once', 'secret': 'ref'}),
    ('approvalToken', 'admin', {'op': 'approvalToken', 'id': 14,
                                'token': TOKEN}),
    ('grants.list', 'admin', {'op': 'grants.list', 'id': 15, 'host': 'bigbeast'}),
    ('grantList', 'admin', {'op': 'grantList', 'id': 15, 'grants': [GRANT]}),
    ('approvalToken written into a server\'s key file (phase C)', 'admin',
     {'op': 'approvalToken', 'id': 258, 'token': TOKEN, 'written': True}),
    ('grants.list with a filter (phase C)', 'admin',
     {'op': 'grants.list', 'id': 259,
      'filter': {'labels': ['servers'], 'program': '/usr/bin/', 'decisions': ['allow'],
                 'unusedSince': '2026-06-01T00:00:00Z'}}),
    ('grantList with kind and pinHolds (phase C)', 'admin',
     {'op': 'grantList', 'id': 259, 'grants': [{**GRANT, 'kind': 'script', 'pinHolds': True}]}),
    ('grants.add', 'admin', {'op': 'grants.add', 'id': 16, 'grant': {
        'host': 'bigbeast', 'subject': 'exe /usr/local/bin/backup', 'secret': 'store fleet',
        'decision': 'allow', 'pin': 'off'}}),
    ('grants.add of a Docker host\'s Compose service (phase D)', 'admin',
     {'op': 'grants.add', 'id': 339, 'grant': {
         'host': 'bigbeast', 'subject': 'docker bigbeast/shop/api image sha256:' + 'a1' * 32,
         'secret': 'store shop', 'decision': 'allow'}}),
    ('grants.revoke', 'admin', {'op': 'grants.revoke', 'id': 17, 'host': 'bigbeast',
                                'grantId': 'g-0001'}),
    ('grants.revokeMany (phase C)', 'admin',
     {'op': 'grants.revokeMany', 'id': 260, 'grants': [{'host': 'bigbeast', 'grantId': 'g-0001'},
                                                       {'host': 'bigbeast', 'grantId': 'g-0002'}]}),
    ('grantsRevoked (phase C)', 'admin',
     {'op': 'grantsRevoked', 'id': 260, 'revoked': [
         {'host': 'bigbeast', 'grantId': 'g-0001', 'delivered': True},
         {'host': 'bigbeast', 'grantId': 'g-0002', 'delivered': True}]}),
    ('grants.update (phase C)', 'admin',
     {'op': 'grants.update', 'id': 261, 'grants': [{'host': 'bigbeast', 'grantId': 'g-0001'}],
      'decision': 'confirm', 'expires': '2027-03-01T00:00:00Z'}),
    ('grantsUpdated (phase C)', 'admin',
     {'op': 'grantsUpdated', 'id': 261,
      'updated': [{'host': 'bigbeast', 'grantId': 'g-0001', 'delivered': False}],
      'refused': [{'host': 'bigbeast', 'grantId': 'g-0003', 'reason': 'never'}]}),
    ('device.label (phase C)', 'admin',
     {'op': 'device.label', 'id': 262, 'device': 'bigbeast', 'labels': ['servers', 'eu']}),
    ('approvers.cliSwitch', 'admin', {'op': 'approvers.cliSwitch', 'id': 18, 'on': False}),
    ('audit.query', 'admin', {'op': 'audit.query', 'id': 19, 'from': '2026-11-13T00:00:00Z',
                              'to': '2026-11-14T00:00:00Z', 'ref': 'db.main'}),
    ('auditRecords', 'admin', {'op': 'auditRecords', 'id': 19, 'records': [
        {'time': '2026-11-13T09:00:01Z', 'host': 'bigbeast', 'identity': IDENTITY,
         'refs': ['[env:prod]db.main'], 'outcome': 'allowed', 'grantId': 'g-0001'}]}),
    ('audit.hosts', 'admin', {'op': 'audit.hosts', 'id': 253}),
    ('auditHosts', 'admin', {'op': 'auditHosts', 'id': 253, 'hosts': [
        {'host': 'bigbeast', 'since': '2026-12-01T00:00:00Z', 'baseSeq': 0, 'seq': 42,
         'hash': '5' * 64, 'signedSeq': 42, 'signedTime': '2026-12-06T09:00:00Z',
         'received': '2026-12-06T09:00:02Z'}]}),
    ('hosts.state', 'admin', {'op': 'hosts.state', 'id': 270}),
    ('hostsState', 'admin', {'op': 'hostsState', 'id': 270, 'hosts': [
        {'host': 'bigbeast', 'received': '2026-12-11T17:49:00Z', 'connected': True,
         'hostKeys': {'state': 'offline', 'reason': 'offline', 'version': 7,
                      'writer': 'mbp', 'fetchedAt': '2026-12-11T17:42:00Z'},
         'stores': [{'name': 'dev_vault', 'state': 'offline', 'source': 'cache',
                     'fetchedAt': '2026-12-11T17:42:00Z', 'notPushed': 0}]}]}),
    ('audit.host.query', 'admin', {'op': 'audit.host.query', 'id': 254, 'host': 'bigbeast',
                                   'from': '2026-12-06T00:00:00Z',
                                   'to': '2026-12-07T00:00:00Z', 'outcome': 'allowed'}),
    ('audit.verify', 'admin', {'op': 'audit.verify', 'id': 255, 'host': 'bigbeast'}),
    ('auditVerified', 'admin', {'op': 'auditVerified', 'id': 255, 'host': 'bigbeast',
                                'ok': False, 'baseSeq': 0, 'seq': 17, 'signedSeq': 16,
                                'brokenSeq': 18, 'brokenReason': 'gap'}),
    ('event unlock_needed', 'admin', {'op': 'unlock_needed', 'identity': IDENTITY}),
    ('event approval_needed', 'admin',
     {'op': 'approval_needed', 'approvalId': 'a-17', 'host': 'bigbeast', 'identity': IDENTITY,
      'refs': REFS,
      'resolved': [{'store': 'prod', 'path': 'Db/Main', 'kind': 'login'}],
      'hostHint': 'bigbeast (Linux, over SSH from mbp)', 'approvalCode': CODE,
      'profile': 'production'}),
    ('event approval_needed from a Docker container (phase D)', 'admin',
     {'op': 'approval_needed', 'approvalId': 'a-44', 'host': 'bigbeast',
      'identity': {'kind': 'exe', 'exe': '/app/server', 'args': [], 'cwd': '/app',
                   'uid': 65532,
                   'container': {'host': 'bigbeast', 'project': 'shop', 'service': 'api',
                                 'containerId': '4c' * 32, 'name': 'shop-api-1',
                                 'image': 'shop-api:1.4',
                                 'imageDigest': 'sha256:' + 'a1' * 32,
                                 'exeHash': 'c3' * 32}},
      'refs': ['shop/Db/Main#Password'],
      'resolved': [{'store': 'shop', 'path': 'Db/Main', 'kind': 'login'}],
      'profile': 'production'}),
    ('event approval_needed for development secrets (phase C)', 'admin',
     {'op': 'approval_needed', 'approvalId': 'a-31', 'host': 'mbp', 'identity': IDENTITY,
      'refs': ['[env:dev]db.main'],
      'resolved': [{'store': 'dev', 'path': 'Db/Main', 'kind': 'login'}],
      'development': ['injection-variables', 'folder-pin'], 'profile': 'dev-workstation'}),
    ('event approval_closed', 'admin', {'op': 'approval_closed', 'approvalId': 'a-17',
                                        'outcome': 'approved'}),
    ('event locked', 'admin', {'op': 'locked'}),
    ('event unlocked', 'admin', {'op': 'unlocked'}),
    ('event store_changed', 'admin', {'op': 'store_changed', 'store': 'fleet',
                                      'revision': '9e107d9d372bb682'}),
    ('event store_state', 'admin',
     {'op': 'store_state', 'store': 'prod', 'state': 'token_expired', 'source': 'cache',
      'fetchedAt': '2026-11-12T22:10:00Z', 'notPushed': 0}),
    ('event store_state key changed', 'admin',
     {'op': 'store_state', 'store': 'crew', 'state': 'needs_unlock', 'source': 'cache',
      'fetchedAt': '2026-11-19T10:00:00Z', 'notPushed': 0, 'keyChanged': True}),
    ('event store_state rewritten', 'admin',
     {'op': 'store_state', 'store': 'fleet', 'state': 'current', 'source': 'github',
      'fetchedAt': '2026-11-12T22:10:00Z', 'notPushed': 0,
      'rewritten': {'head': 'f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0'}}),
    ('event store_state rolled back (phase C)', 'admin',
     {'op': 'store_state', 'store': 'fleet', 'state': 'rolled_back', 'source': 'github',
      'fetchedAt': '2026-12-06T08:59:30Z', 'notPushed': 0,
      'rollback': {'known': 12, 'found': 9}}),
    ('event security_profile (phase C)', 'admin',
     {'op': 'security_profile', 'device': 'bigbeast', 'profile': 'dev-server'}),
    ('event host_state (phase C)', 'admin', {'op': 'host_state', 'host': 'bigbeast'}),
    ('event audit_alert (phase C)', 'admin',
     {'op': 'audit_alert', 'host': 'bigbeast', 'kind': 'lag',
      'message': 'no audit from bigbeast for 26 hours'}),
    ('event audit_alert ended (phase C)', 'admin',
     {'op': 'audit_alert', 'host': 'bigbeast', 'kind': None}),
    ('history.resolve', 'admin', {'op': 'history.resolve', 'id': 39, 'store': 'fleet',
                                  'take': 'merge'}),
    ('keys.rotate', 'admin', {'op': 'keys.rotate', 'id': 43}),
    ('keysRotated', 'admin', {'op': 'keysRotated', 'id': 43,
                              'approverKeyId': '0f1e2d3c4b5a69788796a5b4c3d2e1f0',
                              'resigned': 2, 'delivered': ['bigbeast'],
                              'pending': ['legiondary01']}),
    ('derive.test', 'admin', {'op': 'derive.test', 'id': 252, 'store': 'team',
                               'uuid': '0f1e2d3c4b5a69788796a5b4c3d2e1f0'}),
    ('token.set', 'admin', {'op': 'token.set', 'id': 42, 'repository': 'al-the-bear/demo-vaults',
                            'token': 'github_pat_demo0000000000000000'}),
    ('tokenSet', 'admin', {'op': 'tokenSet', 'id': 42, 'repository': 'al-the-bear/demo-vaults',
                           'where': 'keychain', 'expiresAt': '2027-02-01T09:00:00Z'}),
    ('event key_expiry', 'admin', {'op': 'key_expiry', 'key': 'github token',
                                   'expiresAt': '2026-12-01T00:00:00Z', 'daysLeft': 18}),
    ('event rate_limited', 'admin', {'op': 'rate_limited', 'identity': IDENTITY,
                                     'until': '2026-11-13T09:10:00Z'}),
    ('event proposal (phase B)', 'admin', {'op': 'proposal', 'url': 'https://example.org',
                                           'userName': 'demo', 'password': 'demo-password-2'}),
    ('github.app (phase B)', 'admin', {'op': 'github.app', 'id': 50}),
    ('githubApp (phase B)', 'admin',
     {'op': 'githubApp', 'id': 50, 'state': 'signed_in', 'clientId': 'Iv23demoClientId',
      'signedInClientId': 'Iv23demoClientId', 'login': 'demo-user',
      'accessExpiresAt': '2026-11-13T17:00:00Z', 'refreshExpiresAt': '2027-05-15T09:00:00Z'}),
    ('github.app.configure (phase B)', 'admin',
     {'op': 'github.app.configure', 'id': 51, 'clientId': 'Iv23demoClientId'}),
    ('github.signIn (phase B)', 'admin', {'op': 'github.signIn', 'id': 52}),
    ('deviceCode (phase B)', 'admin',
     {'op': 'deviceCode', 'id': 52, 'userCode': 'WDJB-MJHT',
      'verificationUri': 'https://github.com/login/device', 'expiresIn': 900, 'interval': 5}),
    ('github.signOut (phase B)', 'admin', {'op': 'github.signOut', 'id': 53}),
    ('event github_sign_in (phase B)', 'admin',
     {'op': 'github_sign_in', 'outcome': 'signed_in', 'login': 'demo-user'}),
    ('github.repository.targets (phase D)', 'admin',
     {'op': 'github.repository.targets', 'id': 54}),
    ('githubRepositoryTargets (phase D)', 'admin',
     {'op': 'githubRepositoryTargets', 'id': 54, 'targets': [
         {'owner': 'demo-user', 'kind': 'user', 'canCreate': True,
          'allRepositories': True,
          'settingsUrl': 'https://github.com/settings/installations/11',
          'appSlug': 'tom-secrets-demo'},
         {'owner': 'demo-org', 'kind': 'organization', 'canCreate': False,
          'allRepositories': False,
          'settingsUrl':
              'https://github.com/organizations/demo-org/settings/installations/22'}]}),
    ('github.repository.create (phase D)', 'admin',
     {'op': 'github.repository.create', 'id': 55, 'owner': 'demo-user',
      'name': 'demo-control'}),
    ('githubRepository (phase D)', 'admin',
     {'op': 'githubRepository', 'id': 55, 'repository': 'demo-user/demo-control'}),
    ('error: the App may not create repositories there (phase D)', 'admin',
     {'op': 'error', 'id': 56, 'kind': 'denied',
      'message': 'the App may not create repositories there: give it Administration: write',
      'details': {'reason': 'no_permission',
                  'settingsUrl':
                      'https://github.com/organizations/demo-org/settings/installations/22'}}),
]


# --------------------------------------------------------------------------
# Phase D (sections 4.8, 6.15-6.21): frames of the device's realm requests,
# the realm references, the invitations and the store's messages.
# --------------------------------------------------------------------------

def _sealed(label: str, n: int = 31) -> dict:
    return {'nonce': b64(derive(f'{label} nonce', 12)), 'ciphertext': b64(derive(label, n))}


def _hex(label: str, n: int = 32) -> str:
    return derive(label, n).hex()


STORE_SERVER = _hex('store server fingerprint')


def _signatures(label: str) -> list:
    """A signature list in its shape; not a signature that verifies (the
    store's objects are signed in section 9's way, which signatures.json
    checks for the objects of 9.4)."""
    key = _hex(f'{label} key', 16)
    return [{'alg': 'ed25519', 'keyId': key, 'sig': b64(derive(f'{label} ed25519', 64))},
            {'alg': 'ml-dsa-65', 'keyId': key, 'sig': b64(derive(f'{label} ml-dsa-65', 3309))}]


SIGNED_HEAD = {'server': STORE_SERVER, 'client': 'acme', 'realm': 'main',
               'vault': 'primary.kdbx', 'version': '12', 'blob': _hex('store blob 12'),
               'device': 'mbp', 'time': '2026-12-16T09:00:00Z',
               'signatures': _signatures('store head')}
TREE_HEAD = {'server': STORE_SERVER, 'client': 'acme', 'realm': 'main', 'size': 3,
             'root': _hex('store log root'), 'time': '2026-12-16T09:00:00Z',
             'signature': b64(derive('store sth signature', 64))}
STORE_HEAD = {'vault': 'primary.kdbx', 'version': '12', 'blob': _hex('store blob 12'),
              'size': 48211, 'written': '2026-12-16T09:00:00Z', 'writer': 'mbp',
              'previousBlob': _hex('store blob 11'), 'signatures': _signatures('store write')}
APPROVER_KEY = {'ed25519': b64(derive('store mbp ed25519 public')),
                'mlDsa65': b64(derive('store mbp ml-dsa-65 public', 1952))}
DEVICE_LIST = {'server': STORE_SERVER, 'client': 'acme', 'realm': 'main',
               'vault': 'primary.kdbx', 'version': '2',
               'devices': [{'device': 'mbp', 'role': 'approver', 'access': 'write',
                            'approverKey': APPROVER_KEY,
                            'approverKeyId': _hex('store mbp key id', 16),
                            'slotKey': b64(derive('store mbp slot key', 1216)),
                            'slotKeyId': 'k' + _hex('store mbp slot id', 8)},
                           {'device': 'phone', 'role': 'device', 'access': 'write',
                            'approverKeyId': _hex('store phone key id', 16)}],
               'admin': 'mbp', 'issued': '2026-12-16T09:00:00Z',
               'signatures': _signatures('store devices')}
ADMIN_LIST = {'server': STORE_SERVER, 'client': 'acme', 'version': '1',
              'admins': [{'device': 'mbp', 'approverKey': APPROVER_KEY,
                          'approverKeyId': _hex('store mbp key id', 16)}],
              'writer': 'mbp', 'issued': '2026-12-16T08:00:00Z',
              'signatures': _signatures('store admins')}
POLICY = {'maxRealms': 2, 'storageKinds': ['local', 'github'], 'quotaBytes': 1073741824,
          'maxVaults': 256, 'maxBlobBytes': 134217728, 'keepVersions': 20}
STORE_AUDIT_RECORD = {
    'seq': 3, 'prev': _hex('store audit 2'), 'at': '2026-12-16T09:05:01Z',
    'event': 'fetched', 'device': 'phone', 'keyId': _hex('store phone key id', 16),
    'vault': 'primary.kdbx', 'version': '13', 'size': 48302, 'address': '192.0.2.7',
    'hash': _hex('store audit 3')}
STORE_AUDIT_HEAD = {
    'server': STORE_SERVER, 'client': 'acme', 'realm': 'main', 'seq': 3,
    'hash': _hex('store audit 3'), 'time': '2026-12-16T09:05:02Z',
    'signature': b64(derive('store audit head signature', 3373))}


FRAMES.extend([
    ('realm.list (phase D)', 'admin', {'op': 'realm.list', 'id': 300}),
    ('realms (phase D)', 'admin',
     {'op': 'realms', 'id': 300, 'realms': [
         {'name': 'default', 'kind': 'github', 'locator': 'github:al-the-bear/demo-vaults/primary.kdbx',
          'default': True, 'locked': False, 'primary': 'primary'},
         {'name': 'acme', 'uid': 'a' * 26, 'kind': 'tsm',
          'locator': 'tsm:https://tsm.example.org/acme/main/primary.kdbx',
          'server': 'https://tsm.example.org', 'client': 'acme', 'realmId': 'main',
          'default': False, 'locked': True, 'primary': 'primary'}]}),
    ('realm.add (phase D)', 'admin',
     {'op': 'realm.add', 'id': 301, 'name': 'family',
      'primary': 'github:demo-family/vaults/primary.kdbx',
      'password': _sealed('sealed realm add password'),
      'token': _sealed('sealed realm add token', 40)}),
    ('realm.create (phase D)', 'admin',
     {'op': 'realm.create', 'id': 302, 'name': 'lab', 'primary': 'file:/demo/lab/primary.kdbx',
      'password': _sealed('sealed realm create password'), 'kind': 'kdbx'}),
    ('realm.create on a server (phase D)', 'admin',
     {'op': 'realm.create', 'id': 312, 'name': 'team',
      'server': {'address': 'https://tsm.example.org', 'client': 'acme'},
      'realm': 'team', 'storage': 'github', 'repository': 'acme-demo/vaults',
      'token': _sealed('sealed realm create token', 40),
      'password': _sealed('sealed realm create password')}),
    ('ok of realm.create (phase D)', 'admin',
     {'op': 'ok', 'id': 302, 'realm': 'lab', 'uid': 'b' * 26}),
    ('ok of realm.default (phase D)', 'admin',
     {'op': 'ok', 'id': 305, 'restart': True,
      'backup': '/demo/data/realm-default-backup/20261226T120000Z'}),
    ('realm.remove (phase D)', 'admin',
     {'op': 'realm.remove', 'id': 303, 'realm': 'lab',
      'password': _sealed('sealed realm remove password')}),
    ('realm.pair (phase D)', 'admin',
     {'op': 'realm.pair', 'id': 309, 'name': 'acme', 'address': '10.8.0.7', 'port': 47900,
      'code': _sealed('sealed realm pair code', 20),
      'password': _sealed('sealed realm pair password'),
      'approvalLink': '10.8.0.1:47731'}),
    ('ok of realm.pair (phase D)', 'admin',
     {'op': 'ok', 'id': 309, 'realm': 'acme', 'giver': 'mbp', 'vaults': ['primary'],
      'uid': 'c' * 26,
      'serverRealm': {'address': 'https://tsm.example.org', 'client': 'acme',
                      'realm': 'main'}}),
    ('realm.leave (phase D)', 'admin',
     {'op': 'realm.leave', 'id': 310, 'realm': 'acme',
      'password': _sealed('sealed realm leave password')}),
    ('realm.rename (phase D)', 'admin',
     {'op': 'realm.rename', 'id': 304, 'realm': 'family', 'to': 'home'}),
    ('realm.default (phase D)', 'admin', {'op': 'realm.default', 'id': 305, 'realm': 'acme'}),
    ('invite.server (phase D)', 'admin',
     {'op': 'invite.server', 'id': 311, 'link': _sealed('sealed invite link', 120)}),
    ('ok of invite.server (phase D)', 'admin',
     {'op': 'ok', 'id': 311, 'server': 'https://tsm.example.org',
      'words': 'apple bridge cloud dance eagle fable grape harbor'}),
    ('invite.redeem (phase D)', 'admin',
     {'op': 'invite.redeem', 'id': 306, 'link': _sealed('sealed invite link', 120),
      'code': _sealed('sealed invite code', 8), 'name': 'acme',
      'password': _sealed('sealed invite password'),
      'create': {'realm': 'main', 'storage': 'local'},
      'address': 'https://10.8.0.5:8443'}),
    ('ok of invite.redeem (phase D)', 'admin',
     {'op': 'ok', 'id': 306, 'realm': 'acme', 'client': 'acme',
      'server': 'https://tsm.example.org',
      'words': 'apple bridge cloud dance eagle fable grape harbor'}),
    ('splitView.resolve (phase D)', 'admin',
     {'op': 'splitView.resolve', 'id': 307, 'realm': 'acme', 'store': 'team',
      'keep': _hex('store blob 12')}),
    ('reload in a realm (phase D)', 'admin',
     {'op': 'reload', 'id': 308, 'realm': 'acme'}),
    ('event split_view (phase D)', 'admin',
     {'op': 'split_view', 'realm': 'acme', 'server': SIGNED_HEAD['server'],
      'client': SIGNED_HEAD['client'], 'serverRealm': SIGNED_HEAD['realm'],
      'vault': 'primary.kdbx', 'store': 'team', 'reason': 'fork',
      'heads': [SIGNED_HEAD, {**SIGNED_HEAD, 'blob': _hex('store blob 12 forked'),
                              'device': 'phone'}],
      'raised': '2026-12-16T10:00:00Z', 'resolved': False}),
    ('event store_alert (phase D)', 'admin',
     {'op': 'store_alert', 'realm': 'acme', 'kind': 'outside_write',
      'vault': 'primary.kdbx', 'store': 'primary',
      'message': 'primary.kdbx was written to the repository directly, not through the '
                 'server, while only the server may write it',
      'server': SIGNED_HEAD['server'], 'address': 'https://tsm.example.org',
      'client': 'acme', 'serverRealm': 'home', 'blob': _hex('store blob outside'),
      'seen': '2026-12-21T10:00:00Z', 'at': '2026-12-21T10:00:01Z'}),
    ('audit.stores (phase D)', 'admin', {'op': 'audit.stores', 'id': 311}),
    ('auditStores (phase D)', 'admin', {'op': 'auditStores', 'id': 311, 'stores': [
        {'audit': 'https://tsm.example.org/acme/main', 'address': 'https://tsm.example.org',
         'server': SIGNED_HEAD['server'], 'client': 'acme', 'serverRealm': 'main',
         'records': 3, 'received': '2026-12-16T09:05:02Z', 'connected': True,
         'admin': True}]}),
    ('audit.store.query (phase D)', 'admin',
     {'op': 'audit.store.query', 'id': 312, 'audit': 'https://tsm.example.org/acme/main',
      'from': 2}),
    ('auditStore (phase D)', 'admin',
     {'op': 'auditStore', 'id': 312, 'audit': 'https://tsm.example.org/acme/main',
      'records': [STORE_AUDIT_RECORD]}),
    ('error: a realm the service does not hold (phase D)', 'client',
     {'op': 'error', 'id': 309, 'kind': 'not_found', 'message': 'no realm named lab',
      'details': {'reason': 'realm'}}),
    ('error: a save stopped by a split view (phase D)', 'admin',
     {'op': 'error', 'id': 310, 'kind': 'denied',
      'message': 'two heads of this vault conflict: resolve the split view first',
      'details': {'reason': 'split_view'}}),
])


# The realm references (section 4.8): new cases beside references.json's.
REALM_VALID = [
    'acme:db.main',
    'acme:[env:prod]fleet/Cloud/AWS/root#UserName',
    '[realm:acme]db.main',
    '[realm:acme,env:prod]db.main',
    '[env:prod,realm:acme]fleet/~0123456789ABCDEF0123456789abcdef',
    'default:db.main',
    'my-realm_2:team/Web%3AAdmin',
    'a' * 64 + ':db.main',
]
REALM_INVALID = [
    ('Acme:db.main', 'bad_realm'),
    ('1acme:db.main', 'bad_realm'),
    (':db.main', 'bad_realm'),
    ('a' * 65 + ':db.main', 'bad_realm'),
    ('[realm:a%2Fb]db.main', 'bad_realm'),
    ('[realm:Acme]db.main', 'bad_realm'),
    ('acme:[realm:acme]db.main', 'duplicate_realm'),
    ('[realm:acme,realm:lab]db.main', 'duplicate_realm'),
    ('acme:', 'empty_target'),
    ('acme:[env:prod]', 'empty_target'),
    ('acme:db.main#a:b', 'reserved_character'),
    ('acme:lab:db.main', 'bad_key'),
]
REALM_FORMAT = [
    {'qualifiers': [{'dimension': 'env', 'value': 'prod'}], 'realm': 'acme',
     'realmGiven': True, 'target': {'kind': 'key', 'key': 'db.main'}, 'field': 'Password'},
    {'qualifiers': [], 'realm': None, 'realmGiven': False,
     'target': {'kind': 'path', 'store': 'team', 'segments': ['Web', 'Admin']},
     'field': 'UserName'},
]


def _parsed(text: str, realms: bool) -> dict:
    result = tp.parse(text, realms)
    return {'parsed': {k: v for k, v in result.items() if k != 'canonical'},
            'canonical': result['canonical']}


def references_realms() -> dict:
    base = references()
    keeps, changed, valid, invalid = [], [], [], []
    for case in base['valid']:
        now = _parsed(case['input'], True)
        keeps.append({'input': case['input'], **now})
    for case in base['invalid']:
        try:
            now = _parsed(case['input'], True)
            changed.append({'input': case['input'], 'withoutRealms': {'reason': case['reason']},
                            'withRealms': {'canonical': now['canonical']}})
        except tp.Malformed as e:
            if e.reason == case['reason']:
                invalid.append({'input': case['input'], 'reason': e.reason})
            else:
                changed.append({'input': case['input'], 'withoutRealms': {'reason': case['reason']},
                                'withRealms': {'reason': e.reason}})
    for text in REALM_VALID:
        result = _parsed(text, True)
        assert tp.parse(result['canonical'], True)['canonical'] == result['canonical'], text
        valid.append({'input': text, **result})
        try:
            before = {'canonical': tp.parse(text)['canonical']}
        except tp.Malformed as e:
            before = {'reason': e.reason}
        changed.append({'input': text, 'withoutRealms': before,
                        'withRealms': {'canonical': result['canonical']}})
    for text, reason in REALM_INVALID:
        try:
            tp.parse(text, True)
        except tp.Malformed as e:
            assert e.reason == reason, (text, e.reason, reason)
            invalid.append({'input': text, 'reason': reason})
            continue
        raise AssertionError(f'{text!r} parsed')
    formats = []
    for parsed in REALM_FORMAT:
        text = tp.format_reference(parsed)
        back = tp.parse(text, True)
        formats.append({'parsed': parsed, 'formatted': text, 'reparsed': {
            k: back[k] for k in ('qualifiers', 'realm', 'realmGiven', 'target', 'field',
                                 'fieldGiven')}})
    return {'note': 'The realm grammar of section 4.8, with the feature `realms` on: every '
                    'valid case of references.json with its parse result (now with realm '
                    'and realmGiven), the cases of references.json whose outcome the '
                    'feature changes, with their outcome without and with the feature (changed: '
                    'a realm prefix was malformed before, a realm: binding was a dimension), '
                    'the realm cases, every invalid case with '
                    'its reason, and formatting cases.',
            'maxReferenceBytes': tp.MAX_REFERENCE_BYTES, 'maxRealmBytes': tp.REALM_MAX_BYTES,
            'valid': keeps + valid, 'changed': changed, 'invalid': invalid,
            'format': formats}


# The invitations (section 6.19).
INVITE_ID = base64.b32encode(derive('invite id', 10)).decode().lower()
INVITE_SECRET = derive('invite link secret', 16)
INVITE_FINGERPRINT = _hex('store server fingerprint')


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip('=')


def _link(host: str = 'tsm.example.org', invitation: str = INVITE_ID,
          fingerprint: str = INVITE_FINGERPRINT, secret: str | None = None) -> str:
    return (f'tsm-invite:https://{host}/{invitation}?k={fingerprint}#'
            f'{secret if secret is not None else _b64url(INVITE_SECRET)}')


INVALID_LINKS = [
    ('http, not https', _link().replace('https://', 'http://')),
    ('another scheme', _link().replace('tsm-invite:', 'tsm:')),
    ('a tunnel over http', _link().replace('tsm-invite:https://', 'tsm-invite:tunnel+http://')),
    ('no fragment', _link().split('#')[0]),
    ('no fingerprint', _link().replace('?k=' + INVITE_FINGERPRINT, '')),
    ('a fingerprint in upper case', _link(fingerprint=INVITE_FINGERPRINT.upper())),
    ('a short fingerprint', _link(fingerprint=INVITE_FINGERPRINT[:62])),
    ('an invitation id of 15 characters', _link(invitation=INVITE_ID[:15])),
    ('an invitation id with 1 and 0', _link(invitation='0123456789abcdef')),
    ('a secret of 15 bytes', _link(secret=_b64url(INVITE_SECRET[:15]))),
    ('a secret in standard base64', _link(secret=_b64url(bytes([251] * 16)).replace('-', '+')
                                          .replace('_', '/'))),
    ('a secret not in its canonical form', _link(secret=_b64url(INVITE_SECRET)[:-1] + 'R')),
    ('an upper-case host', _link(host='TSM.example.org')),
    ('the default port written', _link(host='tsm.example.org:443')),
    ('a path of two segments', _link(invitation=INVITE_ID + '/x')),
]


def invitations() -> dict:
    links = []
    for host in ('tsm.example.org', 'tsm.example.org:8443', 'localhost:9443'):
        text = _link(host=host)
        links.append({'link': text, 'parsed': tp.parse_invitation(text),
                      'secretHex': INVITE_SECRET.hex()})
    for scheme, host in (('tunnel+https', 'relay.example.org'), ('e2e+https', 'tsm.example.net')):
        text = _link(host=host).replace('tsm-invite:https://', f'tsm-invite:{scheme}://')
        links.append({'link': text, 'parsed': tp.parse_invitation(text),
                      'secretHex': INVITE_SECRET.hex()})
    bad = []
    for why, text in INVALID_LINKS:
        try:
            tp.parse_invitation(text)
        except tp.BadInvitation:
            bad.append({'why': why, 'link': text})
            continue
        raise AssertionError(f'{why}: {text!r} parsed')
    words = tp.identity_words()
    codes = [{'input': text, 'normal': tp.normal_code(text)} for text in (
        '4711-0815', '47110815', ' 4711 0815 ',
        f'{words[3]}-{words[17]}-{words[200]}-{words[255]}',
        f'{words[3].upper()} {words[17]}  {words[200]}-{words[255]}')]
    bad_codes = []
    for text in ('4711-081', '4711-08155', 'abcd-efgh', f'{words[3]}-{words[17]}-{words[200]}',
                 f'{words[3]}-{words[17]}-{words[200]}-notaword', ''):
        try:
            tp.normal_code(text)
        except tp.BadInvitation:
            bad_codes.append(text)
            continue
        raise AssertionError(f'code {text!r} read')

    kem = json.loads((VECTORS / 'invitation_kem.json').read_text())
    code = '4711-0815'
    w = tp.invite_w(INVITE_SECRET, code)
    x = int.from_bytes(derive('invite device spake2 x'), 'big') % tp._N_ORDER
    y = int.from_bytes(derive('invite server spake2 y'), 'big') % tp._N_ORDER
    ident_b = tp.invite_server_identity(INVITE_ID)
    device = tp.spake2(w, x, 'A', tp.INVITE_DEVICE, ident_b, tp.INVITE_AAD)
    server = tp.spake2(w, y, 'B', tp.INVITE_DEVICE, ident_b, tp.INVITE_AAD,
                       device['message'])
    device = tp.spake2(w, x, 'A', tp.INVITE_DEVICE, ident_b, tp.INVITE_AAD, server['message'])
    assert device['ke'] == server['ke'] and device['confirmA'] == server['confirmA']
    ek, ct, ss = (base64.b64decode(kem[k]) for k in
                  ('encapsulationKey', 'ciphertext', 'sharedSecret'))
    keys = tp.invite_keys(device['ke'], device['tt'], ek, ct, ss)
    wrong_w = tp.invite_w(INVITE_SECRET, '4711-0816')
    wrong = tp.spake2(wrong_w, x, 'A', tp.INVITE_DEVICE, ident_b, tp.INVITE_AAD,
                      server['message'])
    assert wrong['confirmA'] != server['confirmA']
    redemption = {
        'invitation': INVITE_ID, 'linkSecret': b64(INVITE_SECRET), 'code': code,
        'identityA': tp.INVITE_DEVICE.decode(), 'identityB': ident_b.decode(),
        'aad': tp.INVITE_AAD.decode(),
        'w': w.to_bytes(32, 'big').hex(), 'x': x.to_bytes(32, 'big').hex(),
        'y': y.to_bytes(32, 'big').hex(),
        'pA': device['message'].hex(), 'pB': server['message'].hex(),
        'transcriptHex': device['tt'].hex(), 'ke': device['ke'].hex(),
        'confirmA': device['confirmA'].hex(), 'confirmB': device['confirmB'].hex(),
        'mlKem': {k: kem[k] for k in ('mlKemSeed', 'encapsulationCoins', 'encapsulationKey',
                                     'ciphertext', 'sharedSecret')},
        **{k: v.hex() for k, v in keys.items()},
        'wrongCode': {'code': '4711-0816', 'w': wrong_w.to_bytes(32, 'big').hex(),
                      'pA': wrong['message'].hex(), 'confirmA': wrong['confirmA'].hex(),
                      'note': 'the device typed a wrong code: its confirmation does not '
                              'match the server\'s, which answers wrong_code'},
        'frames': [
            {'op': 'hello', 'version': 1},
            {'op': 'hello', 'version': 1, 'message': b64(server['message'])},
            {'op': 'message', 'message': b64(device['message'])},
            {'op': 'confirm', 'mac': b64(device['confirmA'])},
            {'op': 'confirm', 'mac': b64(server['confirmB'])},
            {'op': 'kem', 'encapsulationKey': kem['encapsulationKey']},
            {'op': 'kem', 'ciphertext': kem['ciphertext']},
            {'op': 'confirm', 'mac': b64(keys['sessionConfirmA'])},
            {'op': 'confirm', 'mac': b64(keys['sessionConfirmB'])},
        ],
    }
    return {'note': 'Invitations of section 6.19: links with their parts and links that are '
                    'malformed (reason invitation); codes with their normal form and codes '
                    'that are not one; and a redemption from fixed inputs: SPAKE2 (P-256, '
                    'RFC 9382) with its messages, transcript, Ke and confirmations, the '
                    'ML-KEM-768 exchange (from invitation_kem.json), the channel and '
                    'session keys with the session confirmations, the plain and the sealed '
                    'messages in order (the sealed ones as their plaintext; frames 6 to 9 '
                    'are XChaCha20-Poly1305 boxes under the channel key, then the session '
                    'key), and a wrong code.',
            'links': links, 'invalidLinks': bad, 'codes': codes, 'invalidCodes': bad_codes,
            'redemption': redemption}


# The store's and the owner's messages (sections 6.17, 6.18).
STORE_MESSAGES = [
    {'op': 'store.challenged', 'address': 'https://tsm.example.org',
     'nonce': b64(derive('store nonce')),
     'clientNonce': b64(derive('store client nonce')), 'time': '2026-12-16T09:00:00Z',
     'identity': b64(derive('store identity public', 1984)),
     'signature': b64(derive('store challenge signature', 3373))},
    {'op': 'store.auth', 'client': 'acme', 'realm': 'main', 'device': 'mbp',
     'keyId': _hex('store mbp key id', 16), 'nonce': b64(derive('store nonce')),
     'clientNonce': b64(derive('store client nonce')), 'time': '2026-12-16T09:00:01Z',
     'signatures': _signatures('store auth')},
    {'op': 'store.session', 'token': _b64url(derive('store session token')),
     'expires': '2026-12-16T09:15:01Z',
     'access': {'read': ['primary.kdbx', 'team/web.kdbx.tsmx'], 'write': ['primary.kdbx']}},
    {'op': 'store.head', 'client': 'acme', 'realm': 'main'},
    {'op': 'store.heads', 'heads': [STORE_HEAD,
                                    {'vault': 'team/web.kdbx.tsmx', 'version': '3',
                                     'blob': _hex('store blob web 3'), 'size': 9120,
                                     'written': '2026-12-15T18:00:00Z', 'outside': True}],
     'sth': TREE_HEAD},
    {'op': 'store.write', 'client': 'acme', 'realm': 'main', 'vault': 'primary.kdbx',
     'version': '13', 'previousBlob': _hex('store blob 12'), 'blob': _hex('store blob 13'),
     'size': 48302, 'writer': 'mbp', 'written': '2026-12-16T09:05:00Z',
     'signatures': _signatures('store write 13')},
    {'op': 'store.written', 'vault': 'primary.kdbx', 'version': '13',
     'blob': _hex('store blob 13'), 'sth': {**TREE_HEAD, 'size': 4}},
    {'op': 'store.delete', 'client': 'acme', 'realm': 'main', 'vault': 'team/web.kdbx.tsmx',
     'version': '4', 'previousBlob': _hex('store blob web 3'), 'deleter': 'mbp',
     'deleted': '2026-12-16T09:06:00Z', 'signatures': _signatures('store delete')},
    {'op': 'store.deleted', 'vault': 'team/web.kdbx.tsmx', 'sth': {**TREE_HEAD, 'size': 5}},
    {'op': 'store.uploaded', 'blob': _hex('store blob 13')},
    {'op': 'store.history', 'client': 'acme', 'realm': 'main', 'vault': 'primary.kdbx'},
    {'op': 'store.versions', 'vault': 'primary.kdbx', 'versions': [STORE_HEAD]},
    {'op': 'store.devices', 'client': 'acme', 'realm': 'main'},
    {'op': 'store.deviceLists', 'admins': ADMIN_LIST, 'lists': [DEVICE_LIST]},
    {'op': 'store.devices.set', 'client': 'acme', 'realm': 'main', 'list': DEVICE_LIST},
    {'op': 'store.admins.set', 'client': 'acme', 'admins': ADMIN_LIST},
    {'op': 'store.log.proof', 'client': 'acme', 'realm': 'main', 'from': 3, 'to': 5,
     'leaves': [_hex('store leaf 13')]},
    {'op': 'store.log', 'sth': {**TREE_HEAD, 'size': 5},
     'consistency': [_hex('store consistency 1'), _hex('store consistency 2')],
     'inclusion': [{'leaf': _hex('store leaf 13'), 'index': 3,
                    'path': [_hex('store path 1'), _hex('store path 2')]}]},
    {'op': 'store.heads.put', 'client': 'acme', 'realm': 'main', 'heads': [SIGNED_HEAD]},
    {'op': 'store.audit', 'client': 'acme', 'realm': 'main', 'from': 2},
    {'op': 'store.auditRecords', 'records': [STORE_AUDIT_RECORD],
     'auditHead': STORE_AUDIT_HEAD},
    {'op': 'store.audit.ack', 'client': 'acme', 'realm': 'main', 'upTo': 3},
    {'op': 'store.audit.acked', 'upTo': 3},
    {'op': 'store.subscribed', 'server': STORE_SERVER, 'client': 'acme', 'realm': 'main',
     'mode': 'direct', 'pingSeconds': 30, 'expires': '2026-12-16T09:15:01Z',
     'audit': {'seq': 3, 'acknowledged': 2}},
    {'op': 'store.push', 'kind': 'head', 'client': 'acme', 'realm': 'main',
     'head': STORE_HEAD},
    {'op': 'store.push', 'kind': 'audit', 'client': 'acme', 'realm': 'main',
     'records': [STORE_AUDIT_RECORD], 'auditHead': STORE_AUDIT_HEAD},
    {'op': 'store.signed', 'client': 'acme', 'device': 'mbp',
     'keyId': _hex('store mbp key id', 16),
     'body': '{"op":"store.realm.create","client":"acme","realm":"family","storage":"local"}',
     'nonce': b64(derive('store request nonce', 16)), 'time': '2026-12-16T09:07:00Z',
     'signatures': _signatures('store request')},
    {'op': 'store.realms', 'client': 'acme'},
    {'op': 'store.realmList', 'realms': [
        {'realm': 'main', 'storage': 'local', 'mode': 'direct', 'vaults': 2, 'bytes': 57422},
        {'realm': 'web', 'storage': 'github', 'mode': 'serverOnly', 'vaults': 1,
         'bytes': 9120, 'repository': 'acme-demo/vaults'}]},
    {'op': 'store.realm.create', 'client': 'acme', 'realm': 'family', 'storage': 'local',
     'devices': DEVICE_LIST},
    {'op': 'store.realm.remove', 'client': 'acme', 'realm': 'family', 'purge': False},
    {'op': 'store.realm.adopt', 'client': 'acme', 'realm': 'web',
     'repository': 'acme-demo/vaults', 'token': 'github_pat_demo0000000000000000',
     'devices': DEVICE_LIST},
    {'op': 'store.realm.serverOnly', 'client': 'acme', 'realm': 'web', 'on': True},
    {'op': 'store.realm.migrate', 'client': 'acme', 'realm': 'web', 'storage': 'local'},
    {'op': 'store.realm.migrate', 'client': 'acme', 'realm': 'web', 'storage': 'local',
     'dryRun': True},
    {'op': 'store.migration', 'realm': 'web', 'from': 'github', 'to': 'local', 'vaults': 2,
     'loss': {'storage': 'github', 'commits': 41}},
    {'op': 'owner.request',
     'body': '{"op":"owner.client.create","client":"acme","name":"Acme Demo",'
             '"policy":{"maxRealms":2,"storageKinds":["local","github"]}}',
     'nonce': b64(derive('owner nonce', 16)), 'time': '2026-12-16T08:00:00Z',
     'signature': b64(derive('owner signature', 3373))},
    {'op': 'owner.client.create', 'client': 'acme', 'name': 'Acme Demo', 'policy': POLICY,
     'admin': {'device': 'mbp', 'approverKey': APPROVER_KEY}},
    {'op': 'owner.client.update', 'client': 'acme', 'policy': {**POLICY, 'maxRealms': 3}},
    {'op': 'owner.client.suspend', 'client': 'acme', 'suspended': True},
    {'op': 'owner.client.remove', 'client': 'acme', 'purge': False},
    {'op': 'owner.clientInfo', 'client': 'acme', 'name': 'Acme Demo', 'policy': POLICY,
     'state': 'active', 'realms': ['main', 'web'],
     'usage': {'bytes': 66542, 'realms': 2, 'vaults': 3}},
    {'op': 'owner.clients'},
    {'op': 'owner.clientList', 'clients': [{'client': 'acme', 'name': 'Acme Demo',
                                            'policy': POLICY, 'state': 'active'}]},
    {'op': 'owner.realms', 'client': 'acme'},
    {'op': 'owner.realmList', 'realms': [
        {'client': 'acme', 'realm': 'main', 'storage': 'local', 'vaults': 2, 'bytes': 57422,
         'lastWrite': '2026-12-16T09:05:00Z', 'mode': 'direct'}]},
    {'op': 'owner.realm.map', 'client': 'acme', 'realm': 'legacy', 'path': '/srv/tsm/legacy'},
    {'op': 'owner.invite.create', 'client': 'acme', 'expiresDays': 7, 'code': 'digits'},
    {'op': 'owner.invitation', 'invitation': INVITE_ID, 'link': _link(), 'code': '4711-0815',
     'expires': '2026-12-23T08:00:00Z', 'fingerprint': INVITE_FINGERPRINT,
     'words': '-'.join(tp.identity_words()[b] for b in bytes.fromhex(INVITE_FINGERPRINT)[:8])},
    {'op': 'owner.invites', 'client': 'acme'},
    {'op': 'owner.invitationList', 'invitations': [
        {'invitation': INVITE_ID, 'client': 'acme', 'created': '2026-12-16T08:00:00Z',
         'expires': '2026-12-23T08:00:00Z', 'state': 'open', 'failures': 1}]},
    {'op': 'owner.invite.revoke', 'invitation': INVITE_ID},
    {'op': 'error', 'kind': 'not_found', 'message': 'no such realm',
     'details': {'reason': 'realm'}},
    {'op': 'error', 'kind': 'denied', 'message': 'the vault moved on: fetch and merge',
     'details': {'reason': 'stale_base'}},
]


def store_vectors() -> dict:
    return {'note': 'One example of every message of the tsm server\'s store (6.17) and '
                    'administration (6.18), each valid against its schema. They travel '
                    'as HTTPS bodies, not as frames; the signatures in them have the shape '
                    'of section 9.3 and do not verify.',
            'messages': STORE_MESSAGES}


# --------------------------------------------------------------------------
# Phase D, deployment setups (sections 6.22-6.26): the server key, the
# admission files, the sealed backup's header, and the new messages.
# --------------------------------------------------------------------------

SERVER_KEY = {'server': STORE_SERVER, 'key': b64(derive('server link key xwing public', 1216)),
              'created': '2026-12-16T07:00:00Z',
              'signature': b64(derive('server key statement signature', 3373))}

FRAMES.extend([
    ('invite.admission (phase D)', 'admin',
     {'op': 'invite.admission', 'id': 311,
      'invitation': _sealed('sealed invitation file', 2400),
      'code': _sealed('sealed admission code', 8), 'name': 'acme',
      'create': {'realm': 'main', 'storage': 'object'}}),
    ('admissionFile (phase D)', 'admin',
     {'op': 'admissionFile', 'id': 311,
      'file': '-----BEGIN AGE ENCRYPTED FILE-----\n' + b64(derive('admission file', 900))
      + '\n-----END AGE ENCRYPTED FILE-----\n',
      'name': INVITE_ID + '.tsm-admission', 'invitation': INVITE_ID,
      'words': 'apple bridge cloud dance eagle fable grape harbor'}),
    ('invite.import (phase D)', 'admin',
     {'op': 'invite.import', 'id': 312,
      'file': '-----BEGIN AGE ENCRYPTED FILE-----\n' + b64(derive('admitted file', 700))
      + '\n-----END AGE ENCRYPTED FILE-----\n',
      'code': _sealed('sealed import code', 8),
      'password': _sealed('sealed import password')}),
    ('event realms_changed (phase D)', 'admin',
     {'op': 'realms_changed', 'realms': [
         {'name': 'default', 'kind': 'file', 'locator': 'file:/demo/primary.kdbx',
          'default': True, 'locked': False, 'primary': 'primary'}]}),
])

STORE_MESSAGES.extend([
    {'op': 'store.serverKey', 'identity': b64(derive('store identity public', 1984)),
     'serverKey': SERVER_KEY},
    {'op': 'tunnel.register', 'server': STORE_SERVER,
     'identity': b64(derive('store identity public', 1984)), 'serverKey': SERVER_KEY,
     'time': '2026-12-16T07:00:05Z', 'signature': b64(derive('tunnel register signature', 3373))},
    {'op': 'tunnel.server', 'server': STORE_SERVER,
     'identity': b64(derive('store identity public', 1984)), 'serverKey': SERVER_KEY},
    {'op': 'owner.request',
     'body': '{"op":"owner.client.remove","client":"acme"}',
     'nonce': b64(derive('owner k3 nonce', 16)), 'time': '2026-12-16T08:10:00Z',
     'signatures': [{'key': _hex('owner key operator'),
                     'signature': b64(derive('owner k3 operator signature', 3373))}]},
    {'op': 'owner.proposal', 'id': base64.b32encode(derive('proposal id', 10)).decode().lower(),
     'body': '{"op":"owner.client.remove","client":"acme"}',
     'signers': [_hex('owner key operator')], 'needed': 1, 'expires': '2026-12-23T08:10:00Z'},
    {'op': 'owner.cosign', 'id': base64.b32encode(derive('proposal id', 10)).decode().lower(),
     'signature': {'key': _hex('owner key client'),
                   'signature': b64(derive('owner k3 client signature', 3373))}},
    {'op': 'owner.proposals'},
    {'op': 'owner.proposalList', 'proposals': [
        {'id': base64.b32encode(derive('proposal id', 10)).decode().lower(),
         'body': '{"op":"owner.client.remove","client":"acme"}',
         'nonce': b64(derive('owner k3 nonce', 16)), 'time': '2026-12-16T08:10:00Z',
         'signers': [_hex('owner key operator')], 'signerLabels': ['operator'],
         'needed': 1, 'threshold': 2, 'expires': '2026-12-23T08:10:00Z'}]},
    {'op': 'owner.keys.set', 'threshold': 2, 'keys': [
        {'label': 'operator', 'publicKey': b64(derive('owner key operator public', 1984))},
        {'label': 'client', 'publicKey': b64(derive('owner key client public', 1984))}]},
    {'op': 'owner.backup.run', 'targets': ['object:demo-backups/tsm', 'path:/srv/backup'],
     'sealed': True},
    {'op': 'owner.backupInfo', 'file': 'tsm-backup-20261216T090000Z.tsm-backup',
     'size': 1048576, 'created': '2026-12-16T09:00:00Z', 'sealed': True,
     'targets': ['object:demo-backups/tsm', 'path:/srv/backup']},
    {'op': 'owner.backups'},
    {'op': 'owner.backupList', 'backups': [
        {'file': 'tsm-backup-20261216T090000Z.tsm-backup', 'size': 1048576,
         'created': '2026-12-16T09:00:00Z', 'sealed': True}]},
    {'op': 'owner.audit', 'target': 'owner', 'client': 'acme',
     'since': '2026-12-01T00:00:00Z', 'limit': 50},
    {'op': 'owner.auditList', 'records': [
        {'writer': 'store@demo-host', 'index': 41,
         'hash': '3f' * 32, 'at': '2026-12-16T09:00:00Z',
         'actor': 'owner-fingerprint-demo', 'target': 'owner',
         'key': 'owner.client.suspend', 'tenant': 'acme', 'outcome': 'succeeded',
         'event': 'owner.client.suspend'}]},
    {'op': 'owner.admission.import', 'file': b64(derive('admission file', 900))},
    {'op': 'owner.admission', 'invitation': INVITE_ID, 'client': 'acme', 'device': 'mbp',
     'file': b64(derive('admitted file', 700))},
])
for _message in STORE_MESSAGES:
    if _message['op'] == 'owner.invitation':
        _message.update(serverKey=SERVER_KEY, via='direct')


def admission() -> dict:
    """The offline admission files of section 6.23: their plaintexts, the
    proof key, the signed bytes and the proofs."""
    key = tp.admission_key(INVITE_SECRET, '4711-0815')
    invite_file = {'format': 'tsm-invite', 'version': 1, 'link': _link(),
                   'serverKey': SERVER_KEY,
                   'identity': b64(derive('store identity public', 1984))}
    request = {
        'format': 'tsm-admission-request', 'version': 1, 'invitation': INVITE_ID,
        'server': INVITE_FINGERPRINT, 'device': 'mbp', 'platform': 'macos',
        'approverKey': APPROVER_KEY, 'slotKey': b64(derive('store mbp slot key', 1216)),
        'create': {'realm': 'main', 'storage': 'local'},
        'created': '2026-12-16T09:30:00Z', 'nonce': b64(derive('admission nonce', 16)),
    }
    req_bytes = tp.admission_signed_bytes('tsm-admission-request-v1', request)
    request_mac = tp.admission_mac(key, 'tsm-admission-request-v1', request)
    request_file = {**request, 'signatures': _signatures('admission request'),
                    'mac': b64(request_mac)}
    answer = {
        'format': 'tsm-admission-answer', 'version': 1, 'invitation': INVITE_ID,
        'server': INVITE_FINGERPRINT, 'device': 'mbp', 'client': 'acme',
        'clientName': 'Acme Demo', 'realm': 'main',
        'locator': 'tsm:tunnel+https://relay.example.org/' + INVITE_FINGERPRINT +
                   '/acme/main/primary.kdbx',
        'reach': {'via': 'tunnel', 'relay': 'tsm:https://relay.example.org'},
        'admins': ADMIN_LIST, 'created': '2026-12-16T10:00:00Z',
        'identity': b64(derive('store identity public', 1984)),
    }
    ans_bytes = tp.admission_signed_bytes('tsm-admission-answer-v1', answer)
    answer_mac = tp.admission_mac(key, 'tsm-admission-answer-v1', answer)
    answer_file = {**answer, 'mac': b64(answer_mac),
                   'signature': b64(derive('admission answer signature', 3373))}
    wrong = tp.admission_mac(tp.admission_key(INVITE_SECRET, '4711-0816'),
                             'tsm-admission-request-v1', request)
    assert wrong != request_mac
    return {'note': 'The offline admission of section 6.23 from fixed inputs: the invitation '
                    'file, the proof key K from the link secret and the code, the request and '
                    'answer plaintexts (each sealed with age v1 to the server link key and the '
                    'device slot key respectively, not shown), their signed bytes and proofs, '
                    'and the proof a wrong code gives. The signatures have the shape of 9.3 '
                    'and do not verify.',
            'linkSecret': b64(INVITE_SECRET), 'code': '4711-0815',
            'proofKey': key.hex(), 'inviteFile': invite_file,
            'request': request_file, 'requestSignedBytesHex': req_bytes.hex(),
            'requestMac': request_mac.hex(),
            'answer': answer_file, 'answerSignedBytesHex': ans_bytes.hex(),
            'answerMac': answer_mac.hex(),
            'wrongCode': {'code': '4711-0816', 'requestMac': wrong.hex()}}


BAD_HEADERS = [
    ('not JSON', b'tsm-backup v1\nage-encryption.org/v1\n'),
    ('members out of order',
     b'{"format":"tsm-backup","version":1,"created":"2026-12-16T09:00:00Z",'
     b'"id":"' + b'A' * 22 + b'"}\nage-encryption.org/v1\n'),
    ('an extra member',
     b'{"created":"2026-12-16T09:00:00Z","format":"tsm-backup","id":"' + b'A' * 22 +
     b'","server":"x","version":1}\nage-encryption.org/v1\n'),
    ('another version',
     b'{"created":"2026-12-16T09:00:00Z","format":"tsm-backup","id":"' + b'A' * 22 +
     b'","version":2}\nage-encryption.org/v1\n'),
    ('a short id',
     b'{"created":"2026-12-16T09:00:00Z","format":"tsm-backup","id":"AAAA","version":1}\n'
     b'age-encryption.org/v1\n'),
    ('a time with an offset',
     b'{"created":"2026-12-16T09:00:00+01:00","format":"tsm-backup","id":"' + b'A' * 22 +
     b'","version":1}\nage-encryption.org/v1\n'),
    ('no age file after it', b'{"created":"2026-12-16T09:00:00Z","format":"tsm-backup","id":"' +
     b'A' * 22 + b'","version":1}\n-----BEGIN AGE ENCRYPTED FILE-----\n'),
    ('no line end within 1,024 bytes', b'{' + b' ' * 1100),
]


def backups() -> dict:
    """The sealed backup header of section 6.25, valid and not, and a manifest."""
    backup_id = _b64url(derive('backup id', 16))
    header = tp.backup_header('2026-12-16T09:00:00Z', backup_id)
    start = header + b'age-encryption.org/v1\n-> mlkem768x25519 ...\n'
    parsed = tp.parse_backup_header(start)
    bad = []
    for why, data in BAD_HEADERS:
        try:
            tp.parse_backup_header(data)
        except tp.BadBackupHeader:
            bad.append({'why': why, 'hex': data.hex()})
            continue
        raise AssertionError(f'backup header ({why}) read')
    manifest = {
        'format': 'tsm-backup-manifest', 'version': 1, 'headerHash': parsed['headerHash'],
        'server': STORE_SERVER, 'created': '2026-12-16T09:00:00Z',
        'clients': ['acme'],
        'files': [
            {'path': 'server/identity.pub', 'size': 1984, 'sha256': _hex('backup f1')},
            {'path': 'server/owner.json', 'size': 4210, 'sha256': _hex('backup f2')},
            {'path': 'clients/acme/client.json', 'size': 9022, 'sha256': _hex('backup f3')},
            {'path': 'clients/acme/realms/main/realm.json', 'size': 211,
             'sha256': _hex('backup f4')},
            {'path': 'clients/acme/realms/main/lists/primary.kdbx.json', 'size': 8344,
             'sha256': _hex('backup f5')},
            {'path': 'clients/acme/realms/main/heads/primary.kdbx.json', 'size': 7071,
             'sha256': _hex('backup f6')},
            {'path': 'clients/acme/realms/main/blobs/' + _hex('store blob 12'), 'size': 48211,
             'sha256': _hex('store blob 12')},
            {'path': 'clients/acme/realms/main/log/leaves.json', 'size': 21311,
             'sha256': _hex('backup f8')},
        ],
    }
    return {'note': 'The sealed backup of section 6.25: a header line (canonical JSON, '
                    'members sorted, a line feed) followed by an age v1 file whose plaintext '
                    'is a tar archive with manifest.json first. The header with what a reader '
                    'takes from it; headers a reader refuses; and a manifest, whose '
                    'headerHash binds the header to the sealed content.',
            'header': header.decode(), 'headerHex': header.hex(), 'parsed': parsed,
            'invalid': bad, 'manifest': manifest}


# --------------------------------------------------------------------------
# Phase D, workload machines (sections 6.27-6.32).
# --------------------------------------------------------------------------

ENROLL_SECRET = _b64url(derive('enroll token secret', 32))
ENROLL_TOKEN_ID = base64.b32encode(derive('enroll token id', 10)).decode().lower()
ENROLL_TOKEN = f'tsmenroll1.web-api.{ENROLL_TOKEN_ID}.{ENROLL_SECRET}'
ENROLL_REQUEST = {
    'format': 'tsm-enrollment-request', 'version': 1, 'group': 'web-api',
    'device': 'web-api-7f3k', 'identity': b64(derive('member identity public', 1984)),
    'approverKey': {'ed25519': b64(derive('member ed25519 public')),
                    'mlDsa65': b64(derive('member ml-dsa-65 public', 1952))},
    'slotKey': b64(derive('member slot key', 1216)), 'platform': 'linux',
    'versions': {'service': '0.70.0', 'protocol': 1, 'state': 3},
    'created': '2026-12-16T11:00:00Z', 'nonce': b64(derive('enroll nonce', 16)),
}
ENROLL_POLICY = {
    'id': 'pol-web-api-1', 'group': 'web-api', 'issuer': 'mbp',
    'created': '2026-12-16T10:00:00Z', 'expires': '2027-12-16T10:00:00Z',
    'rules': [{'platform': 'aws', 'match': {'account': '123456789012',
                                            'role': 'arn:aws:iam::123456789012:role/web-api'}},
              {'platform': 'kubernetes',
               'match': {'issuer': 'https://oidc.eks.eu-central-1.amazonaws.com/id/DEMO',
                         'namespace': 'web', 'serviceAccount': 'web-api'}}],
    'tokens': 'approve', 'agents': [_hex('enroll agent key id', 16)], 'maxMembers': 32,
    'confirm': False, 'staleAfter': 86400,
}
RELEASE = {
    'id': 'rel-web-api-2-4-1', 'scope': 'group:web-api', 'program': 'web-api',
    'platform': 'linux-x64', 'version': '2.4.1', 'previousHash': _hex('web-api 2.4.0'),
    'hash': _hex('web-api 2.4.1'), 'released': '2026-12-16T12:00:00Z',
    'releaseKey': _hex('release key id', 16),
}
RELEASE_IMAGES = {
    'id': 'web-api-2-4-1', 'scope': 'group:web-api', 'program': 'registry.example/web-api',
    'platform': 'oci', 'version': '2.4.1', 'previousHash': 'sha256:' + _hex('image 2.4.0'),
    'hash': 'sha256:' + _hex('image 2.4.1 index'),
    'images': ['sha256:' + _hex('image 2.4.1 amd64'), 'sha256:' + _hex('image 2.4.1 arm64')],
    'released': '2026-12-16T12:00:00Z', 'releaseKey': _hex('release key id', 16),
}
GROUP_MEMBERS = {
    'group': 'web-api', 'version': 7,
    'members': [{'device': 'web-api-7f3k', 'identity': _hex('member identity fingerprint'),
                 'state': 'active'},
                {'device': 'web-api-9q2m', 'identity': _hex('member 2 identity fingerprint'),
                 'state': 'active'}],
    'approvers': [_hex('approver mbp key id', 16)], 'written': '2026-12-16T11:05:00Z',
    'writer': 'mbp',
}

FRAMES.extend([
    ('groups.list (phase D)', 'admin', {'op': 'groups.list', 'id': 320}),
    ('groups (phase D)', 'admin',
     {'op': 'groups', 'id': 320, 'groups': [
         {'group': 'web-api', 'members': 2, 'control': 'github:acme-demo/servers-2',
          'vaults': ['web'], 'policy': 'pol-web-api-1', 'layout': 'per_type',
          'readOnly': True, 'tokenRepositories': ['acme-demo/servers-2', 'acme-demo/vaults'],
          'store': {'server': 'https://tsm.acme-demo.example', 'client': 'acme',
                    'realm': 'servers'},
          'move': {'from': 'github:acme-demo/servers/web-api/hosts/groups/web-api.tsmx',
                   'followed': ['web-api-7f3k']}}]}),
    ('group.create (phase D)', 'admin',
     {'op': 'group.create', 'id': 321, 'group': 'web-api',
      'control': 'github:acme-demo/servers/web-api', 'layout': 'per_type',
      'vaults': ['web'], 'readOnly': True}),
    ('group.members (phase D)', 'admin', {'op': 'group.members', 'id': 322, 'group': 'web-api'}),
    ('groupMembers (phase D)', 'admin',
     {'op': 'groupMembers', 'id': 322, 'group': 'web-api', 'members': [
         {'device': 'web-api-7f3k', 'identity': _hex('member identity fingerprint'),
          'state': 'active', 'added': '2026-12-16T11:05:00Z', 'addedBy': 'pol-web-api-1',
          'versions': {'service': '0.70.0', 'protocol': 1, 'state': 3},
          'token': {'repositories': ['acme-demo/servers', 'acme-demo/vaults'],
                    'readOnly': True, 'expires': '2027-06-16T00:00:00.000Z'}}]}),
    ('group.member.remove (phase D)', 'admin',
     {'op': 'group.member.remove', 'id': 323, 'group': 'web-api', 'device': 'web-api-9q2m'}),
    ('group.member.token.set (phase D)', 'admin',
     {'op': 'group.member.token.set', 'id': 330, 'group': 'web-api',
      'device': 'web-api-7f3k',
      'token': {'nonce': b64(derive('member token nonce', 12)),
                'ciphertext': b64(derive('sealed member token', 40))}}),
    ('error: a move a member\'s own token does not reach (phase D)', 'admin',
     {'op': 'error', 'id': 331, 'kind': 'malformed',
      'message': 'the own tokens of web-api-7f3k do not reach acme-demo/servers-2',
      'details': {'reason': 'token', 'problem': 'token_missing_repository',
                  'repositories': ['acme-demo/servers-2'], 'members': ['web-api-7f3k']}}),
    ('group.control.move (phase D)', 'admin',
     {'op': 'group.control.move', 'id': 332, 'group': 'web-api',
      'control': 'github:acme-demo/servers-2', 'layout': 'per_type'}),
    ('group.policy.set (phase D)', 'admin',
     {'op': 'group.policy.set', 'id': 324, 'group': 'web-api',
      'policy': {'rules': ENROLL_POLICY['rules'], 'tokens': 'approve',
                 'agents': ENROLL_POLICY['agents'], 'maxMembers': 32}}),
    ('group.token.create (phase D)', 'admin',
     {'op': 'group.token.create', 'id': 325, 'group': 'web-api', 'ttlMinutes': 60}),
    ('enrollToken (phase D)', 'admin',
     {'op': 'enrollToken', 'id': 325, 'token': ENROLL_TOKEN,
      'expires': '2026-12-16T12:00:00Z'}),
    ('group.enroll.answer (phase D)', 'admin',
     {'op': 'group.enroll.answer', 'id': 326, 'group': 'web-api', 'request': 'enr-1',
      'decision': 'approve'}),
    ('group.releaseKey.set (phase D)', 'admin',
     {'op': 'group.releaseKey.set', 'id': 327, 'group': 'web-api',
      'keyId': _hex('release key id', 16),
      'key': {'ed25519': b64(derive('release ed25519 public')),
              'mlDsa65': b64(derive('release ml-dsa-65 public', 1952))},
      'scope': {'programs': ['web-api'], 'expires': '2027-12-16T00:00:00Z'}}),
    ('grants.prepare (phase D)', 'admin',
     {'op': 'grants.prepare', 'id': 343, 'program': '/opt/web-api/bin/server',
      'hash': _hex('next build', 32)}),
    ('host.releaseKey.set (phase D)', 'admin',
     {'op': 'host.releaseKey.set', 'id': 344, 'host': 'bigbeast',
      'keyId': _hex('release key id', 16),
      'key': {'ed25519': b64(derive('release ed25519 public')),
              'mlDsa65': b64(derive('release ml-dsa-65 public', 1952))},
      'scope': {'programs': ['/opt/web-api/**']}}),
    ('releaseKeys.list (phase D)', 'admin', {'op': 'releaseKeys.list', 'id': 345}),
    ('releaseKeys (phase D)', 'admin',
     {'op': 'releaseKeys', 'id': 345,
      'keys': [{'host': 'bigbeast', 'keyId': _hex('release key id', 16),
                'programs': ['/opt/web-api/**'], 'addedBy': 'mbp'}],
      'published': [{'host': 'mbp', 'time': '2026-12-16T12:00:00Z',
                     'release': '2.4.1', 'version': '2.4.1', 'target': 'bigbeast'}],
      'taken': [{'host': 'bigbeast', 'time': '2026-12-16T12:05:00Z',
                 'release': '2.4.1', 'grantId': 'g-7d2f'}]}),
    ('host.release.publish (phase D)', 'admin',
     {'op': 'host.release.publish', 'id': 346, 'host': 'bigbeast',
      'release': {'id': 'web-api-image-1-5', 'program': 'registry.example/web-api',
                  'platform': 'oci', 'version': '1.5',
                  'previousHash': 'sha256:' + _hex('image a', 32),
                  'hash': 'sha256:' + _hex('image b', 32),
                  'images': ['sha256:' + _hex('image b arm64', 32)],
                  'released': '2026-12-16T12:00:00Z',
                  'releaseKey': _hex('release key id', 16),
                  'signatures': [
                      {'alg': 'ed25519', 'keyId': _hex('release key id', 16),
                       'sig': b64(derive('image ed25519 signature', 64))},
                      {'alg': 'ml-dsa-65', 'keyId': _hex('release key id', 16),
                       'sig': b64(derive('image ml-dsa-65 signature', 3309))}]}}),
    ('group.enclave.get (phase D)', 'admin',
     {'op': 'group.enclave.get', 'id': 359, 'group': 'web-api'}),
    ('group.enclave.set (phase D)', 'admin',
     {'op': 'group.enclave.set', 'id': 360, 'group': 'web-api',
      'kmsKey': 'arn:aws:kms:eu-central-1:111122223333:key/tsm-enclave',
      'region': 'eu-central-1',
      'principal': 'arn:aws:iam::111122223333:role/tsm-enclave-parent',
      'release': {'id': 'tom-secrets-enclave-0-125-0-nitro', 'scope': 'group:web-api',
                  'program': 'tom-secrets-enclave', 'platform': 'nitro',
                  'version': '0.125.0',
                  'hash': ' '.join(f'pcr{i}:' + _hex(f'enclave pcr{i}', 48)
                                   for i in (0, 1, 2, 8)),
                  'released': '2026-12-28T08:00:00Z',
                  'releaseKey': _hex('release key id', 16),
                  'signatures': [
                      {'alg': 'ed25519', 'keyId': _hex('release key id', 16),
                       'sig': b64(derive('enclave ed25519 signature', 64))},
                      {'alg': 'ml-dsa-65', 'keyId': _hex('release key id', 16),
                       'sig': b64(derive('enclave ml-dsa-65 signature', 3309))}]}}),
    ('enclave (phase D)', 'admin',
     {'op': 'enclave', 'id': 359,
      'enclave': {'kmsKey': 'arn:aws:kms:eu-central-1:111122223333:key/tsm-enclave',
                  'region': 'eu-central-1',
                  'principal': 'arn:aws:iam::111122223333:role/tsm-enclave-parent',
                  'current': ' '.join(f'pcr{i}:' + _hex(f'enclave pcr{i}', 48)
                                      for i in (0, 1, 2, 8)),
                  'currentVersion': '0.125.0', 'by': 'mbp',
                  'at': '2026-12-28T08:05:00Z'}}),
    ('host.confidential.get (phase D)', 'admin',
     {'op': 'host.confidential.get', 'id': 361, 'host': 'web1'}),
    ('host.confidential.set (phase D)', 'admin',
     {'op': 'host.confidential.set', 'id': 362, 'host': 'web1', 'platform': 'sev-snp',
      'release': {'id': 'tom-secrets-cvm-0-128-0-sev-snp',
                  'program': 'tom-secrets-cvm', 'platform': 'sev-snp',
                  'version': '0.128.0',
                  'hash': 'measurement:' + _hex('cvm measurement', 48),
                  'released': '2026-12-28T14:00:00Z',
                  'releaseKey': _hex('release key id', 16),
                  'signatures': [
                      {'alg': 'ed25519', 'keyId': _hex('release key id', 16),
                       'sig': b64(derive('cvm ed25519 signature', 64))},
                      {'alg': 'ml-dsa-65', 'keyId': _hex('release key id', 16),
                       'sig': b64(derive('cvm ml-dsa-65 signature', 3309))}]},
      'escrow': True}),
    ('confidential (phase D)', 'admin',
     {'op': 'confidential', 'id': 362,
      'confidential': {'platform': 'sev-snp',
                       'current': 'measurement:' + _hex('cvm measurement', 48),
                       'currentVersion': '0.128.0', 'escrowed': True, 'by': 'mbp',
                       'at': '2026-12-28T14:05:00Z'}}),
    ('group.pin.set (phase D)', 'admin',
     {'op': 'group.pin.set', 'id': 342, 'group': 'web-api', 'grantId': 'g-7d2f',
      'state': _hex('group pin', 32)}),
    ('group.profile (phase D)', 'admin',
     {'op': 'group.profile', 'id': 363, 'group': 'web-api', 'profile': 'production'}),
    ('state.seal (phase D)', 'admin',
     {'op': 'state.seal', 'id': 341,
      'to': 'aws:arn:aws:kms:eu-central-1:111122223333:key/tsm-state',
      'store': 's3://acme-tsm-state/web-api/web-api-7f3k.tsmstate'}),
    ('group.release.publish (phase D)', 'admin',
     {'op': 'group.release.publish', 'id': 340, 'group': 'web-api',
      'release': {'id': 'rel-web-api-2-4-1', 'scope': 'group:web-api',
                  'program': '/opt/web-api/bin/web-api', 'platform': 'linux-x64',
                  'version': '2.4.1', 'previousHash': _hex('release previous hash', 32),
                  'hash': _hex('release hash', 32), 'released': '2026-12-16T12:00:00Z',
                  'releaseKey': _hex('release key id', 16),
                  'signatures': [
                      {'alg': 'ed25519', 'keyId': _hex('release key id', 16),
                       'sig': b64(derive('release ed25519 signature', 64))},
                      {'alg': 'ml-dsa-65', 'keyId': _hex('release key id', 16),
                       'sig': b64(derive('release ml-dsa-65 signature', 3309))}]}}),
    ('event enrollment_needed (phase D)', 'admin',
     {'op': 'enrollment_needed', 'group': 'web-api', 'request': 'enr-1',
      'device': 'web-api-7f3k', 'proof': 'token', 'covered': False}),
    ('group.vaults.set (phase D)', 'admin',
     {'op': 'group.vaults.set', 'id': 328, 'group': 'web-api', 'vaults': ['web-api-prod']}),
    ('group.bundle (phase D)', 'admin',
     {'op': 'group.bundle', 'id': 329, 'group': 'web-api'}),
    ('enrollBundle (phase D)', 'admin',
     {'op': 'enrollBundle', 'id': 329, 'bundle': {
         'format': 'tsm-enrollment-bundle', 'version': 1, 'group': 'web-api',
         'keyFile': 'github:acme/tsm-control/hosts/groups/web-api.tsmx',
         'approvers': [{'device': 'mbp', 'approverKey': APPROVER_KEY,
                        'slotKey': b64(derive('store mbp slot key', 1216))}],
         'relays': [{'relay': 'tsm:https://relay.example.com',
                     'token': 'demo-instance-token'}]}}),
    ('group.enrollments (phase D)', 'admin',
     {'op': 'group.enrollments', 'id': 330, 'group': 'web-api'}),
    ('groupEnrollments (phase D)', 'admin',
     {'op': 'groupEnrollments', 'id': 330, 'requests': [
         {'id': '6b0f3e1a9c2d4e5f60718293a4b5c6d7', 'group': 'web-api',
          'device': 'web-api-7f3k', 'proof': 'token', 'covered': False,
          'platform': 'linux', 'created': '2026-12-16T11:00:00Z',
          'received': '2026-12-16T11:00:04Z', 'via': 'mailbox',
          'words': 'amber basin cedar delta ember fjord grove harbor',
          'versions': {'service': '0.70.0', 'protocol': 1, 'state': 3}}]}),
    ('event enrollment_refused (phase D)', 'admin',
     {'op': 'enrollment_refused', 'group': 'web-api', 'device': 'web-api-9q2m',
      'reason': 'enroll_token', 'message': 'the token was used already'}),
    ('event enrollment_admitted (phase D)', 'admin',
     {'op': 'enrollment_admitted', 'group': 'web-api', 'device': 'web-api-k8s-1',
      'policy': ENROLL_POLICY['id'], 'proof': 'kubernetes',
      'identity': {'issuer': 'https://oidc.eks.eu-central-1.amazonaws.com/id/DEMO',
                   'namespace': 'web', 'serviceAccount': 'web-api', 'pod': 'web-api-5d9c'}}),
    ('event group_member_stale (phase D)', 'admin',
     {'op': 'group_member_stale', 'group': 'web-api', 'device': 'web-api-k8s-1'}),
    ('group.policy.set (phase D): a Kubernetes rule, no person', 'admin',
     {'op': 'group.policy.set', 'id': 333, 'group': 'web-api',
      'policy': {'rules': [{'platform': 'kubernetes',
                            'match': {'issuer': 'https://oidc.eks.eu-central-1.amazonaws.com/id/DEMO',
                                      'namespace': 'web', 'serviceAccount': 'web-api'}}],
                 'maxMembers': 20, 'confirm': False, 'staleAfter': 86400}}),
])

ENROLL_STORE_ID = '6b0f3e1a9c2d4e5f60718293a4b5c6d7'

# [D] The tenant key service (section 6.33).
_KEY = {'client': 'acme-demo', 'key': 'main/uam/tenant-key', 'requestId': 'uam-7f3a'}
_KEY_VERSIONS = [{'version': 1, 'created': '2026-12-01T10:00:00Z', 'state': 'enabled'},
                 {'version': 2, 'created': '2026-12-20T10:00:00Z', 'state': 'enabled'}]
_TRUST = {'id': 'uam', 'kind': 'oidc', 'issuer': 'https://uam.example.org',
          'subject': 'tom-uam', 'audience': 'tsm-key-service'}
STORE_MESSAGES.extend([
    {'op': 'key.wrap', **_KEY, 'plaintext': b64(derive('data key'))},
    {'op': 'key.unwrap', **_KEY, 'ciphertext': b64(derive('wrapped data key', 67))},
    {'op': 'key.version', **_KEY},
    {'op': 'key.status', **_KEY},
    {'op': 'key.rotate', **_KEY},
    {'op': 'key.importKey', 'client': 'acme-demo', 'key': 'main/uam'},
    {'op': 'key.import', 'client': 'acme-demo', 'key': 'main/uam', 'kid': '3f2a9c1be04d7a55',
     'wrapped': b64(derive('rsa aes key wrap', 424))},
    {'op': 'key.confirm', **_KEY},
    {'op': 'key.discard', **_KEY},
    {'op': 'key.answer', 'requestId': 'uam-7f3a', 'key': 'main/uam/tenant-key',
     'version': 2, 'ciphertext': b64(derive('wrapped data key', 67))},
    {'op': 'key.list', 'client': 'acme-demo'},
    {'op': 'key.create', **_KEY},
    {'op': 'key.disable', **_KEY},
    {'op': 'key.enable', **_KEY},
    {'op': 'key.delete', **_KEY, 'confirm': 'main/uam/tenant-key'},
    {'op': 'key.trust.set', 'client': 'acme-demo', 'trust': _TRUST},
    {'op': 'key.trust.remove', 'client': 'acme-demo', 'id': 'uam'},
    {'op': 'key.grant.set', **_KEY, 'principal': 'uam', 'ops': ['decrypt', 'encrypt', 'read']},
    {'op': 'key.grant.revoke', **_KEY, 'principal': 'uam'},
    {'op': 'key.done', 'key': 'main/uam/tenant-key', 'state': 'disabled'},
    {'op': 'key.listed', 'keys': [{'key': 'main/uam/tenant-key', 'state': 'enabled',
                                    'current': 2, 'versions': _KEY_VERSIONS,
                                    'created': '2026-12-01T10:00:00Z',
                                    'grants': {'uam': ['decrypt', 'encrypt', 'read']}}],
     'trusts': [_TRUST]},
    # [D] A confidential server's slot key released by the tsm server
    # (protocol.md 6.11).
    {'op': 'confidential.challenge'},
    {'op': 'confidential.challenged', 'server': 'a' * 43, 'nonce': 'b' * 43,
     'expires': '2026-12-28T18:02:00Z'},
    {'op': 'confidential.release', 'client': 'acme-demo', 'realm': 'cvm', 'host': 'srv',
     'nonce': 'b' * 43, 'platform': 'sev-snp', 'evidence': 'AAAA',
     'certificates': {'vcek': 'AAAA', 'ask': 'AAAA', 'ark': 'AAAA'},
     'recipient': 'age1pq1demo', 'version': '0.131.0'},
    {'op': 'confidential.released', 'sealed': 'AAAA', 'state': 'measurement:' + '11' * 48},
    {'op': 'confidential.set', 'client': 'acme-demo', 'realm': 'cvm', 'host': 'srv',
     'expectation': {'platform': 'sev-snp', 'current': 'measurement:' + '11' * 48,
                     'slotSecret': 'A' * 43 + '='}},
    {'op': 'confidential.get', 'client': 'acme-demo', 'realm': 'cvm', 'host': 'srv'},
    {'op': 'confidential.remove', 'client': 'acme-demo', 'realm': 'cvm', 'host': 'srv'},
    {'op': 'confidential.list', 'client': 'acme-demo'},
    {'op': 'confidential.done', 'realm': 'cvm', 'host': 'srv',
     'confidential': {'platform': 'sev-snp', 'escrowed': True}},
    {'op': 'confidential.listed', 'servers': [
        {'realm': 'cvm', 'host': 'srv',
         'confidential': {'platform': 'sev-snp', 'escrowed': True}}]},
])

STORE_MESSAGES.extend([
    {'op': 'enroll.request',
     'request': {**ENROLL_REQUEST,
                 'proof': {'kind': 'token', 'token': ENROLL_TOKEN_ID,
                           'mac': b64(derive('placeholder mac'))},
                 'signatures': _signatures('enroll request')},
     'client': 'acme-demo', 'realm': 'main'},
    {'op': 'enroll.accepted', 'id': ENROLL_STORE_ID, 'state': 'waiting'},
    {'op': 'enroll.status', 'id': ENROLL_STORE_ID},
    {'op': 'enroll.state', 'id': ENROLL_STORE_ID, 'state': 'approved',
     'groupKeys': 'github:acme-demo/servers/web-api/hosts/groups/web-api.tsmx'},
    {'op': 'store.enrollments', 'client': 'acme-demo', 'realm': 'main'},
    {'op': 'store.enrollmentList', 'requests': [
        {'id': ENROLL_STORE_ID, 'realm': 'main', 'received': '2026-12-16T11:00:04Z',
         'request': {**ENROLL_REQUEST,
                     'proof': {'kind': 'token', 'token': ENROLL_TOKEN_ID,
                               'mac': b64(derive('placeholder mac'))},
                     'signatures': _signatures('enroll request')}}]},
    {'op': 'store.enroll.answer', 'client': 'acme-demo', 'realm': 'main',
     'id': ENROLL_STORE_ID, 'decision': 'approve',
     'groupKeys': 'github:acme-demo/servers/web-api/hosts/groups/web-api.tsmx'},
    {'op': 'store.enroll.answered', 'id': ENROLL_STORE_ID, 'state': 'approved'},
    {'op': 'gateway.auth', 'nonce': b64(derive('gateway nonce')),
     'proof': {'kind': 'kubernetes', 'jwt': 'eyJhbGciOiJSUzI1NiJ9.e30.demo'}},
    {'op': 'gateway.session', 'token': _b64url(derive('gateway session token')),
     'expires': '2026-12-16T11:20:00Z', 'subject': 'k8s:prod/web/web-api',
     'identity': b64(derive('member identity public', 1984)),
     'group': {**GROUP_MEMBERS, 'signatures': _signatures('group members')},
     'tls': hashlib.sha256(b'demo certificate').hexdigest(),
     'signature': b64(derive('gateway session signature', 3373))},
])


def _sealed_file(fields: dict) -> tuple:
    header = tp.sealed_header(fields)
    return header, tp.parse_sealed_header(header + derive('ciphertext', 48))


def _gateway_vectors() -> dict:
    """A gateway session's binding and signed bytes (6.30)."""
    nonce = derive('gateway nonce')
    binding = hashlib.sha256(tp.lps('tsm-gateway-v1') + tp.lps('web-api') + nonce).hexdigest()
    tls = hashlib.sha256(b'demo certificate').hexdigest()
    token = _b64url(derive('gateway session token'))
    signed = nonce + tp.lps('k8s:prod/web/web-api') + tp.lps(token) + tp.lps(tls)
    return {'group': 'web-api', 'nonce': b64(nonce), 'binding': binding,
            'subject': 'k8s:prod/web/web-api', 'token': token, 'tls': tls,
            'sessionBytesHex': signed.hex()}


def workloads() -> dict:
    """Section 6.27-6.31's formats from fixed inputs."""
    token = tp.parse_enroll_token(ENROLL_TOKEN)
    key = tp.enroll_token_key(token['secret'])
    req_bytes = tp.document_signed_bytes('tsm-enroll-request-v1', ENROLL_REQUEST)
    mac = hmac.new(key, req_bytes, hashlib.sha256).digest()
    bad_tokens = [ENROLL_TOKEN.replace('tsmenroll1', 'tsmenroll2'),
                  ENROLL_TOKEN.replace('web-api', 'Web-Api'),
                  ENROLL_TOKEN[:-1], ENROLL_TOKEN[:-1] + 'B' if ENROLL_TOKEN[-1] != 'B' else
                  ENROLL_TOKEN[:-1] + 'C',
                  f'tsmenroll1.web-api.{ENROLL_TOKEN_ID[:15]}.{ENROLL_SECRET}']
    refused_tokens = []
    for text in bad_tokens:
        try:
            tp.parse_enroll_token(text)
        except tp.BadEnrollToken:
            refused_tokens.append(text)
            continue
        raise AssertionError(f'token {text!r} read')
    bundle_fields = {
        'created': '2026-12-16T09:00:00Z', 'expires': '2026-12-23T09:00:00Z',
        'format': 'tsm-bundle', 'id': _b64url(derive('bundle id', 16)),
        'kms': {'key': 'arn:aws:kms:eu-central-1:123456789012:key/demo', 'provider': 'aws'},
        'nonce': b64(derive('bundle nonce', 12)), 'version': 1,
        'wrappedKey': b64(derive('bundle wrapped key', 184))}
    bundle_header, bundle = _sealed_file(bundle_fields)
    state_fields = {
        'created': '2026-12-16T09:30:00Z', 'format': 'tsm-sealed-state',
        'id': _b64url(derive('state id', 16)),
        'kms': {'key': 'projects/demo/locations/europe-west3/keyRings/tsm/cryptoKeys/state',
                'provider': 'gcp'},
        'member': 'web-api-7f3k', 'nonce': b64(derive('state nonce', 12)), 'stateVersion': 3,
        'version': 1, 'wrappedKey': b64(derive('state wrapped key', 113))}
    state_header, state = _sealed_file(state_fields)
    bad_headers = []
    for why, fields in (
            ('an unknown provider', {**bundle_fields, 'kms': {'key': 'k', 'provider': 'vault'}}),
            ('a missing member', {k: v for k, v in bundle_fields.items() if k != 'expires'}),
            ('an extra member', {**state_fields, 'expires': '2026-12-23T09:00:00Z'}),
            ('a short nonce', {**bundle_fields, 'nonce': b64(bytes(8))}),
            ('another version', {**state_fields, 'version': 2})):
        data = tp.sealed_header(fields) + bytes(32)
        try:
            tp.parse_sealed_header(data)
        except tp.BadSealedHeader:
            bad_headers.append({'why': why, 'hex': data.hex()})
            continue
        raise AssertionError(why)
    not_canonical = bundle_header.replace(b',', b', ', 1) + bytes(32)
    try:
        tp.parse_sealed_header(not_canonical)
        raise AssertionError('a header with a space read')
    except tp.BadSealedHeader:
        bad_headers.append({'why': 'not canonical (a space)', 'hex': not_canonical.hex()})
    return {
        'note': 'The workload formats of sections 6.27 to 6.31 from fixed inputs: an '
                'enrollment token, its proof key and the proof over a request\'s signed '
                'bytes; the binding a platform proof carries; an enrollment policy, a group '
                'member statement and a release statement (and one naming further image '
                'digests, tsm-release-v2) with their signed bytes; and the '
                'headers of a KMS-sealed bundle and of sealed state, with their AAD and '
                'the data key id their KMS wrapping is bound to, and headers that are refused. Signatures, the KMS '
                'wrapping and the AES-256-GCM sealing are not computed here.',
        'token': {'text': ENROLL_TOKEN, 'parsed': token, 'proofKey': key.hex(),
                  'refused': refused_tokens},
        'request': ENROLL_REQUEST, 'requestSignedBytesHex': req_bytes.hex(),
        'requestTokenMac': mac.hex(), 'requestBinding': tp.enroll_binding(ENROLL_REQUEST),
        'policy': ENROLL_POLICY,
        'policySignedBytesHex': tp.document_signed_bytes('tsm-enroll-policy-v1',
                                                         ENROLL_POLICY).hex(),
        'groupMembers': GROUP_MEMBERS,
        'groupMembersSignedBytesHex': tp.document_signed_bytes('tsm-groupmembers-v1',
                                                               GROUP_MEMBERS).hex(),
        'release': RELEASE,
        'releaseSignedBytesHex': tp.document_signed_bytes('tsm-release-v1', RELEASE).hex(),
        'releaseImages': RELEASE_IMAGES,
        'releaseImagesSignedBytesHex': tp.document_signed_bytes('tsm-release-v2',
                                                                RELEASE_IMAGES).hex(),
        'gateway': _gateway_vectors(),
        'bundle': {'headerHex': bundle_header.hex(), 'parsed': bundle},
        'sealedState': {'headerHex': state_header.hex(), 'parsed': state},
        'refusedHeaders': bad_headers,
    }


def admin_example() -> dict:
    key = derive('admin key')
    service_nonce = derive('service nonce')
    admin_nonce = derive('admin nonce')
    start = 1794560400000
    return {
        'adminKey': key, 'serviceNonce': service_nonce, 'adminNonce': admin_nonce,
        'serviceStart': start,
        'mac': tp.admin_mac('tsm-admin-v1', key, service_nonce, admin_nonce, start),
        'mac2': tp.admin_mac('tsm-service-v1', key, service_nonce, admin_nonce, start),
    }


def frames() -> dict:
    example = admin_example()
    cases = []
    for name, endpoint, message in FRAMES:
        message = dict(message)
        if message['op'] == 'auth':
            message['mac'] = b64(example['mac'])
        if message['op'] == 'authed':
            message['mac2'] = b64(example['mac2'])
        payload = tp.json_payload(message)
        cases.append({'name': name, 'endpoint': endpoint, 'type': tp.FRAME_JSON,
                      'json': message, 'hex': tp.encode_frame(tp.FRAME_JSON, payload).hex()})
    chunk = tp.binary_chunk(8, b'demo-k')
    cases.append({'name': 'binary chunk of getFile 8 (phase B)', 'endpoint': 'client',
                  'type': tp.FRAME_BINARY, 'requestId': 8, 'chunkHex': b'demo-k'.hex(),
                  'hex': tp.encode_frame(tp.FRAME_BINARY, chunk).hex()})
    invalid = [
        {'name': 'request over 64 KiB: the header alone closes the connection',
         'endpoint': 'client', 'direction': 'to service',
         'hex': ((tp.MAX_REQUEST_PAYLOAD + 1).to_bytes(4, 'big') + b'\x00').hex(),
         'outcome': 'close'},
        {'name': 'a request of exactly 64 KiB is allowed by its length',
         'endpoint': 'client', 'direction': 'to service',
         'hex': (tp.MAX_REQUEST_PAYLOAD.to_bytes(4, 'big') + b'\x00').hex(),
         'outcome': 'read'},
        {'name': 'answer over 1 MiB: the header alone closes the connection',
         'endpoint': 'client', 'direction': 'to client',
         'hex': ((tp.MAX_ANSWER_PAYLOAD + 1).to_bytes(4, 'big') + b'\x00').hex(),
         'outcome': 'close'},
        {'name': 'unknown frame type 2', 'endpoint': 'client', 'direction': 'to service',
         'hex': tp.encode_frame(2, b'{}').hex(), 'outcome': 'close'},
        {'name': 'a binary frame where the peer does not speak binary', 'endpoint': 'client',
         'direction': 'to service', 'hex': tp.encode_frame(1, tp.binary_chunk(1, b'x')).hex(),
         'outcome': 'close'},
        {'name': 'empty payload', 'endpoint': 'client', 'direction': 'to service',
         'hex': tp.encode_frame(0, b'').hex(), 'outcome': 'malformed_close'},
        {'name': 'payload not UTF-8', 'endpoint': 'client', 'direction': 'to service',
         'hex': tp.encode_frame(0, b'{"op":"get","id":1,"ref":"\xff"}').hex(),
         'outcome': 'malformed_close'},
        {'name': 'payload is JSON but not an object', 'endpoint': 'client',
         'direction': 'to service', 'hex': tp.encode_frame(0, b'[1,2]').hex(),
         'outcome': 'malformed_close'},
        {'name': 'object without op', 'endpoint': 'client', 'direction': 'to service',
         'hex': tp.encode_frame(0, b'{"id":1}').hex(), 'outcome': 'malformed_close'},
        {'name': 'duplicate member', 'endpoint': 'client', 'direction': 'to service',
         'hex': tp.encode_frame(0, b'{"op":"get","id":1,"id":2,"ref":"x"}').hex(),
         'outcome': 'malformed_close'},
        {'name': 'a first frame that is not hello', 'endpoint': 'client',
         'direction': 'to service',
         'hex': tp.encode_frame(0, tp.json_payload({'op': 'get', 'id': 1, 'ref': 'x'})).hex(),
         'outcome': 'malformed_close'},
    ]
    return {'note': 'Every frame as hex with its decoded payload. The JSON in the hex is '
                    'compact, keys in the order shown; a reader accepts any valid JSON. '
                    'Invalid frames name what the receiver does (protocol.md section 2.4).',
            'protocol': 1, 'frames': cases, 'invalid': invalid}


# --------------------------------------------------------------------------
# references.json
# --------------------------------------------------------------------------

VALID_REFERENCES = [
    'telegram.bot_token', 'db.main', 'a', 'a1.b_2.c-3',
    '[env:prod]db.main#UserName', '[env:prod,host:bomber]fleet/Cloud/AWS/root',
    '[host:bomber,env:prod]fleet/Cloud/AWS/root', '[env:default]db.main',
    'fleet/Cloud/AWS/root', 'fleet/Cloud/AWS/root#Password', 'fleet/Cloud/AWS/root#URL',
    'fleet/Mail/a%2Fb%23c', 'fleet/Mail/a%2fb', 'fleet/%40host%3Abomber',
    'fleet/%7Etilde', 'fleet/a~b/c@d', 'fleet/~0f3c2a1b4d5e6f708192a3b4c5d6e7f8',
    'fleet/~0F3C2A1B4D5E6F708192A3B4C5D6E7F8#totp', '0store/x', 'fleet/Ssh/k#attachment%3Aid_ed25519',
    'fleet/Grüße/Café', 'fleet/Gr%C3%BC%C3%9Fe', 'fleet/with space/and tab%09', 'fleet/%25',
    '[env:pr%2Cod]db.main', '[region:eu-west_1,env:prod]x.y', 'fleet/Mail/a.b.c#Notes',
    'fleet/a%5Bb%5D%2Cc', 'k#Password', 'k#password', 'fleet/😀/x',
    'store-1/A' + '/b' * 400,
]

INVALID_REFERENCES = [
    ('', 'empty'), ('x' * 1025, 'too_long'), ('fleet/' + 'é' * 510, 'too_long'),
    ('fleet//X', 'empty_segment'), ('fleet/', 'empty_segment'), ('[env:]x', 'empty_segment'),
    ('[]x', 'empty_segment'), ('x#', 'empty_segment'), ('[env:prod', 'unclosed_qualifiers'),
    ('[env:prod]', 'empty_target'), ('#UserName', 'empty_target'),
    ('[env]x', 'bad_binding'), ('[env:a:b]x', 'bad_binding'), ('[Env:prod]x', 'bad_dimension'),
    ('[1env:prod]x', 'bad_dimension'), ('[env:a,env:b]x', 'duplicate_dimension'),
    ('Db.main', 'bad_key'), ('db..main', 'bad_key'), ('db.main.', 'bad_key'), ('-db', 'bad_key'),
    ('db main', 'bad_key'), ('db%2Emain', 'bad_key'), ('Fleet/x', 'bad_store'),
    ('_fleet/x', 'bad_store'), ('fleet/~abc', 'bad_uuid'),
    ('fleet/~0f3c2a1b4d5e6f708192a3b4c5d6e7fz', 'bad_uuid'), ('fleet/@host:bomber/x', 'reserved_prefix'),
    ('fleet/@x', 'reserved_prefix'), ('fleet/a/~b', 'reserved_prefix'),
    ('fleet/~0f3c2a1b4d5e6f708192a3b4c5d6e7f8/x', 'reserved_prefix'),
    ('a.b#c#d', 'reserved_character'), ('fleet/a:b', 'reserved_character'),
    ('fleet/a,b', 'reserved_character'), ('fleet/a[b', 'reserved_character'),
    ('fleet/a]b', 'reserved_character'), ('[env:prod]x]', 'bad_key'),
    ('fleet/a%zz', 'bad_escape'), ('fleet/a%2', 'bad_escape'), ('fleet/a%', 'bad_escape'),
    ('fleet/a%C3', 'bad_utf8'), ('fleet/%C0%AF', 'bad_utf8'), ('fleet/%ED%A0%80', 'bad_utf8'),
    ('fleet/a\tb', 'control_character'), ('fleet/a\x7fb', 'control_character'),
]

FORMAT_CASES = [
    {'qualifiers': [{'dimension': 'host', 'value': 'bomber'}, {'dimension': 'env', 'value': 'prod'}],
     'target': {'kind': 'path', 'store': 'fleet', 'segments': ['Cloud', 'AWS', 'root']},
     'field': 'Password'},
    {'qualifiers': [], 'target': {'kind': 'path', 'store': 'fleet',
                                  'segments': ['@host:bomber', 'Telegram/Bot', 'a#b', '~x', '100%']},
     'field': 'attachment:id_ed25519'},
    {'qualifiers': [{'dimension': 'env', 'value': 'a,b:c'}], 'target': {'kind': 'key', 'key': 'db.main'},
     'field': 'UserName'},
    {'qualifiers': [], 'target': {'kind': 'uuid', 'store': 'fleet',
                                  'uuid': '0F3C2A1B4D5E6F708192A3B4C5D6E7F8'},
     'field': 'totp'},
    {'qualifiers': [], 'target': {'kind': 'path', 'store': 'fleet', 'segments': ['tab\there', 'ok @ mid']},
     'field': 'Notes'},
]


def references() -> dict:
    valid = []
    for text in VALID_REFERENCES:
        result = tp.parse(text)
        canonical = result.pop('canonical')
        assert tp.parse(canonical)['canonical'] == canonical, text
        valid.append({'input': text, 'parsed': result, 'canonical': canonical})
    invalid = []
    for text, reason in INVALID_REFERENCES:
        try:
            tp.parse(text)
        except tp.Malformed as e:
            assert e.reason == reason, (text, e.reason, reason)
            invalid.append({'input': text, 'reason': reason})
            continue
        raise AssertionError(f'{text!r} parsed')
    formats = []
    for parsed in FORMAT_CASES:
        text = tp.format_reference(parsed)
        back = tp.parse(text)
        formats.append({'parsed': parsed, 'formatted': text, 'reparsed': {
            k: back[k] for k in ('qualifiers', 'target', 'field', 'fieldGiven')}})
    return {'note': 'Each valid input with its parse result and canonical form (section 4.5); '
                    'each invalid input with its malformed reason (section 4.6); and formatting '
                    'cases from a parse result. A library must agree on all three.',
            'maxReferenceBytes': tp.MAX_REFERENCE_BYTES,
            'valid': valid, 'invalid': invalid, 'format': formats}


# --------------------------------------------------------------------------
# hmac.json
# --------------------------------------------------------------------------

def hmac_vectors() -> dict:
    cases = []
    example = admin_example()
    cases.append({'name': 'the challenge of frames.json', **{
        k: b64(v) if isinstance(v, bytes) else v for k, v in example.items()}})
    for i, start in enumerate([0, 1, 2 ** 53 - 1, 1794560400123]):
        key = derive(f'admin key {i}')
        sn = derive(f'service nonce {i}')
        an = derive(f'admin nonce {i}')
        cases.append({'name': f'case {i}', 'adminKey': b64(key), 'serviceNonce': b64(sn),
                      'adminNonce': b64(an), 'serviceStart': start,
                      'macInputHex': (b'tsm-admin-v1' + sn + an + start.to_bytes(8, 'big')).hex(),
                      'mac': b64(tp.admin_mac('tsm-admin-v1', key, sn, an, start)),
                      'mac2': b64(tp.admin_mac('tsm-service-v1', key, sn, an, start))})
    return {'note': 'The admin challenge of section 6.1: mac = HMAC-SHA256(adminKey, '
                    '"tsm-admin-v1" || serviceNonce || adminNonce || serviceStart as 8 bytes '
                    'big-endian), mac2 the same under "tsm-service-v1". Keys and nonces are '
                    'demo values derived from labels.', 'cases': cases}


# --------------------------------------------------------------------------
# approval_codes.json
# --------------------------------------------------------------------------

CODE_REQUESTS = [
    ('the request of frames.json', 'bigbeast', 'a-17', IDENTITY, REFS),
    ('an executable, two references, one with an escape', 'bigbeast', 'a-18',
     {'kind': 'exe', 'exe': '/usr/local/bin/backup', 'args': ['backup', '--nightly'],
      'cwd': '/srv', 'uid': 1000},
     ['store-key.backup', 'fleet/Telegram/Bot%2FMain#Token']),
    ('a reference that is not canonical as written', 'legiondary01', 'a-1',
     {'kind': 'interpreter', 'exe': 'C:\\Python312\\python.exe',
      'interpreter': 'C:\\Python312\\python.exe', 'args': ['python', '-c', 'print(1)'],
      'cwd': 'C:\\Code', 'uid': 'S-1-5-21-1004336348-1177238915-682003330-1001'},
     ['[os:windows,env:dev]openai.api_key#Password']),
    ('no arguments, unicode in the path', 'mbp', 'a-9',
     {'kind': 'script', 'exe': '/usr/bin/python3', 'interpreter': '/usr/bin/python3',
      'script': '/Users/demo/Überweisung.py', 'args': [], 'cwd': '/Users/demo', 'uid': 501},
     ['banking.pin']),
]


def approval_codes() -> dict:
    codes = []
    for name, host, approval_id, identity, refs in CODE_REQUESTS:
        codes.append({'name': name, 'host': host, 'approvalId': approval_id,
                      'identity': identity, 'refs': refs,
                      'canonicalRefs': [tp.parse(r)['canonical'] for r in refs],
                      'requestDigestHex': tp.request_digest(identity, refs).hex(),
                      'code': tp.approval_code(host, approval_id, identity, refs)})
    tokens = []
    for i, (host, code) in enumerate([('bigbeast', CODE), ('bigbeast', codes[1]['code']),
                                      ('legiondary01', codes[2]['code'])]):
        key = TOKEN_KEY if i == 0 else derive(f'approval token key {i}')
        for decision in tp.DECISIONS:
            tag_input = (tp.lps('tsm-code-token-v1') + tp.lps(host) + tp.lps(code) +
                         tp.lps(decision))
            tokens.append({'tokenKey': b64(key), 'host': host, 'code': code,
                           'decision': decision, 'tagInputHex': tag_input.hex(),
                           'token': tp.code_token(key, host, code, decision)})
    other_key = derive('approval token key of another approver')
    redeem = [
        {'name': 'the token of frames.json answers a-17 once',
         'token': TOKEN, 'outcome': ['a-17', 'once']},
        {'name': 'the same token typed in lower case, in groups',
         'token': ' '.join(TOKEN.lower()[i:i + 4] for i in range(0, 26, 4)),
         'outcome': ['a-17', 'once']},
        {'name': 'a token of 25 characters', 'token': TOKEN[:-1], 'outcome': None},
        {'name': 'a token for an ended request (no longer waiting)',
         'token': tp.code_token(TOKEN_KEY, 'bigbeast', codes[1]['code'], 'never'),
         'outcome': None},
        {'name': 'a token under a key the host did not record',
         'token': tp.code_token(other_key, 'bigbeast', CODE, 'once'), 'outcome': None},
        {'name': 'a token made for another host',
         'token': tp.code_token(TOKEN_KEY, 'mbp', CODE, 'once'), 'outcome': None},
        {'name': 'a token with its last character changed',
         'token': TOKEN[:-1] + ('A' if TOKEN[-1] != 'A' else 'Q'), 'outcome': None},
    ]
    for case in redeem:
        found = tp.redeem(case['token'], {CODE: 'a-17'}, [TOKEN_KEY], 'bigbeast')
        assert (list(found) if found else None) == case['outcome'], case['name']
    return {'note': 'The approval code and the approval-code token of sections 9.5 and 9.6. '
                    'requestDigestHex is the request digest, code the approval code, '
                    'tagInputHex the HMAC input of the token. redeem: what host bigbeast does '
                    'with a token while only a-17 waits (code ' + CODE + ') and only the '
                    'token key of frames.json is recorded; outcome is [approvalId, decision] '
                    'or null (refused). Keys are demo values derived from labels.',
            'codes': codes, 'tokens': tokens,
            'redeem': {'host': 'bigbeast', 'waiting': {CODE: 'a-17'},
                       'tokenKeys': [b64(TOKEN_KEY)], 'cases': redeem}}


# --------------------------------------------------------------------------
# discovery.json
# --------------------------------------------------------------------------

OWN = {'owner': 1000, 'mode': '0700', 'type': 'directory'}

# (os, env, uid, the facts of /run/user/<uid> or None when it is missing)
DISCOVERY = [
    ('linux', {'XDG_RUNTIME_DIR': '/run/user/1000'}, 1000, None),
    ('linux', {'XDG_RUNTIME_DIR': '/run/user/1000/'}, 1000, None),
    ('linux', {}, 1000, None),
    ('linux', {'XDG_RUNTIME_DIR': ''}, 1001, None),
    ('linux', {'XDG_RUNTIME_DIR': 'relative/dir'}, 1000, None),
    ('linux', {'XDG_RUNTIME_DIR': '/run/user/1000', 'TSM_RUNTIME_DIR': '/srv/tsm-test/'}, 1000, None),
    # The folder logind makes at a login, without XDG_RUNTIME_DIR (an SSH
    # session, a system service): before /tmp when it is the user's own.
    ('linux', {}, 1000, OWN),
    ('linux', {'XDG_RUNTIME_DIR': '/run/user/1000'}, 1000, OWN),
    ('linux', {'XDG_RUNTIME_DIR': '/srv/run'}, 1000, OWN),
    ('linux', {}, 1000, {'owner': 1000, 'mode': '0755', 'type': 'directory'}),
    ('linux', {}, 1000, {'owner': 0, 'mode': '0700', 'type': 'directory'}),
    ('linux', {}, 1000, {'owner': 1000, 'mode': '0700', 'type': 'link'}),
    ('linux', {}, 1001, OWN),
    # TSM_RUNTIME_DIR may list several directories.
    ('linux', {'TSM_RUNTIME_DIR': '/srv/a/tsm/::/srv/b/tsm:/srv/a/tsm'}, 1000, OWN),
    ('macos', {'TMPDIR': '/var/folders/zz/abc123/T/'}, 501, None),
    ('macos', {}, 501, None),
    ('macos', {}, 501, {'owner': 501, 'mode': '0700', 'type': 'directory'}),
    ('macos', {'TMPDIR': '/var/folders/zz/abc123/T/', 'TSM_RUNTIME_DIR': '/Users/demo/tsm'}, 501, None),
    ('windows', {'LOCALAPPDATA': 'C:\\Users\\demo\\AppData\\Local'}, None, None),
    ('windows', {'LOCALAPPDATA': 'C:\\Users\\demo\\AppData\\Local\\'}, None, None),
    ('windows', {'USERPROFILE': 'C:\\Users\\demo'}, None, None),
    ('windows', {}, None, None),
    ('windows', {'LOCALAPPDATA': 'C:\\Users\\demo\\AppData\\Local', 'TSM_RUNTIME_DIR': 'D:\\tsm'}, None, None),
    ('windows', {'TSM_RUNTIME_DIR': 'D:\\tsm\\;E:\\tsm'}, None, None),
]

PORT_FILES = ['49152', '49152\n', '49152\r\n', '1', '65535', '0', '65536', '+80', ' 80', '080',
              '49152\n\n', '', 'abc']


def discovery() -> dict:
    cases = [{'os': os_name, 'env': env, 'uid': uid,
              **({'runUser': run_user} if run_user is not None else {}),
              'expect': tp.discover(os_name, env, uid, run_user)}
             for os_name, env, uid, run_user in DISCOVERY]
    ports = []
    for text in PORT_FILES:
        try:
            ports.append({'text': text, 'port': tp.read_port_file(text)})
        except ValueError:
            ports.append({'text': text, 'port': None})
    return {'note': 'Where a library looks for the service (section 3.1): per OS, environment, '
                    'uid and runUser (the owner, mode and type of /run/user/<uid>; missing when '
                    'absent), the candidate runtime directories in order; directory is the first, '
                    'where a service binds; a client takes the first candidate holding its endpoint, '
                    'else the first. A missing socket or port file there is not_running. Port files '
                    'with the port each yields, or null when the file is unreadable '
                    '(not_running).', 'cases': cases, 'portFiles': ports}


def main() -> None:
    VECTORS.mkdir(exist_ok=True)
    write('frames.json', frames())
    write('references.json', references())
    write('hmac.json', hmac_vectors())
    write('discovery.json', discovery())
    write('approval_codes.json', approval_codes())
    write('references_realms.json', references_realms())
    write('invitations.json', invitations())
    write('store.json', store_vectors())
    write('admission.json', admission())
    write('backups.json', backups())
    write('workloads.json', workloads())
    print(f'{VECTORS}: frames.json, references.json, hmac.json, discovery.json, '
          'approval_codes.json, references_realms.json, invitations.json, store.json, '
          'admission.json, backups.json, workloads.json')


if __name__ == '__main__':
    main()
