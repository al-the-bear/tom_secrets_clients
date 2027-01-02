#!/usr/bin/env python3
# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""Writes protocol/schema/: one JSON Schema (draft 2020-12) per message of
protocol.md, plus common.json with the shared definitions.

    protocol/tool/gen_schemas.py

The schemas are generated so that every message is written once, here, in
the order of protocol.md; check_protocol.py validates every vector frame
against the schema its `op` names. Run by hand after changing a message.
"""
from __future__ import annotations

import json
import pathlib

SCHEMA_DIR = pathlib.Path(__file__).resolve().parent.parent / 'schema'
BASE = 'https://raw.githubusercontent.com/al-the-bear/tom_secrets_clients/main/protocol/schema/'
DRAFT = 'https://json-schema.org/draft/2020-12/schema'


def ref(name: str) -> dict:
    return {'$ref': f'common.json#/$defs/{name}'}


STR = {'type': 'string'}
BOOL = {'type': 'boolean'}
INT0 = {'type': 'integer', 'minimum': 0}

COMMON = {
    'id': {'description': 'A request id, chosen by the client, unique among its open requests.',
           'type': 'integer', 'minimum': 1, 'maximum': 9007199254740991},
    'base64': {'type': 'string', 'pattern': r'^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$'},
    'base64_32': {'description': '32 bytes, standard base64 with padding.',
                  'type': 'string', 'pattern': r'^[A-Za-z0-9+/]{43}=$'},
    'timestamp': {'description': 'RFC 3339 date-time in UTC with a Z.',
                  'type': 'string',
                  'pattern': r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$'},
    'epochMs': {'description': 'Milliseconds since the Unix epoch.', 'type': 'integer', 'minimum': 0},
    'storeName': {'type': 'string', 'pattern': r'^[a-z0-9][a-z0-9_-]*$', 'maxLength': 64},
    'dimensionName': {'type': 'string', 'pattern': r'^[a-z][a-z0-9_-]*$', 'maxLength': 64},
    'uuid': {'description': 'A KDBX entry UUID, 32 lower-case hex digits.',
             'type': 'string', 'pattern': r'^[0-9a-f]{32}$'},
    'reference': {'description': 'A reference (section 4), at most 1 KiB of UTF-8.',
                  'type': 'string', 'minLength': 1, 'maxLength': 1024},
    'dimensions': {'description': 'Dimension values passed beside a reference.',
                   'type': 'object',
                   'propertyNames': {'$ref': '#/$defs/dimensionName'},
                   'additionalProperties': {'type': 'string', 'minLength': 1}},
    'platform': {'enum': ['macos', 'linux', 'windows', 'ios', 'android']},
    'clientInfo': {'type': 'object', 'required': ['name', 'version', 'language'],
                   'properties': {'name': {'type': 'string', 'maxLength': 256},
                                  'version': {'type': 'string', 'maxLength': 64},
                                  'language': {'type': 'string', 'maxLength': 32}}},
    'fileKey': {'description': '[D] The key of a file (section 5.7): its SHA-256 as stored.',
                'type': 'string', 'pattern': r'^tom-file:sha256:[0-9a-f]{64}$'},
    'errorKind': {'enum': ['locked', 'denied', 'not_found', 'ambiguous', 'needs_unlock',
                           'unavailable', 'offline', 'token_expired', 'malformed', 'timeout',
                           'rate_limited', 'unsupported', 'internal']},
    'entryLocation': {'type': 'object', 'required': ['store', 'path', 'uuid'],
                      'properties': {'store': {'$ref': '#/$defs/storeName'}, 'path': STR,
                                     'uuid': {'$ref': '#/$defs/uuid'}}},
    'storeState': {'enum': ['current', 'offline', 'token_expired', 'needs_unlock', 'unavailable',
                            'rolled_back']},
    'source': {'enum': ['github', 'file', 'cache', 'tsm', 'mirror']},
    'backend': {'description': '[D] Where a store is kept, by its locator\'s kind (section '
                '6.3).', 'enum': ['file', 'github', 'tsm']},
    'decision': {'enum': ['once', 'always', 'folder', 'never']},
    'secretScope': {'description': 'What a decision covers: the reference, its store, or all.',
                    'enum': ['ref', 'store', 'all']},
    'pin': {'description': 'hash: pinned; off: by path; relaxed: accept changes until '
            'relaxedUntil; [D] signer:<kind>:<value>: any build its signer signed (section '
            '7.3); signer, in an answer: the prompt\'s signer.',
            'oneOf': [{'enum': ['hash', 'off', 'signer']},
                      {'type': 'string',
                       'pattern': r'^signer:(macos-dr|authenticode|sigstore):.+$'},
                      {'type': 'object', 'required': ['relaxedUntil'],
                       'properties': {'relaxedUntil': {'$ref': '#/$defs/timestamp'}},
                       'additionalProperties': False}]},
    'identity': {'description': 'The measured identity of a peer process (section 7.1).',
                 'type': 'object', 'required': ['kind', 'exe', 'args', 'cwd', 'uid'],
                 'properties': {
                     'kind': {'enum': ['exe', 'script', 'interpreter']},
                     'exe': STR, 'exeHash': {'type': 'string', 'pattern': '^[0-9a-f]{64}$'},
                     'interpreter': STR, 'script': STR,
                     'scriptHash': {'type': 'string', 'pattern': '^[0-9a-f]{64}$'},
                     'packageRoot': STR, 'args': {'type': 'array', 'items': STR}, 'cwd': STR,
                     'parent': {'type': 'object', 'required': ['exe'],
                                'properties': {'exe': STR, 'args': {'type': 'array', 'items': STR},
                                               'script': STR,
                                               'injection': {'type': 'array', 'items': STR},
                                               'parent': {'type': 'object', 'required': ['exe'],
                                                          'properties': {'exe': STR}}}},
                     'uid': {'type': ['integer', 'string']},
                     'browserExtension': {
                         'description': '[B] The browser host only: the extension it serves, '
                                        '<family>:<id> (section 5.5).',
                         'type': 'string',
                         'pattern': '^(chromium|firefox|safari):\\S+$'},
                     'tsm': {'description': "The service's own tsm (section 7.1).", 'const': True},
                     'command': {'description': 'The program tsm run starts, as its request named '
                                 'it (sections 5.2, 7.3).', **STR},
                     'profile': {'description': '[D] The environment profile tsm env runs the '
                                 'command with, as the service checked it (section 5.9).',
                                 'type': 'object', 'required': ['ref', 'dims', 'digest'],
                                 'properties': {'ref': STR,
                                                'dims': {'type': 'object',
                                                         'additionalProperties': STR},
                                                'digest': {'type': 'string',
                                                           'pattern': '^[0-9a-f]{64}$'}}},
                     'injection': {'description': 'The injection variables the process was started '
                                   'with, by name (section 7.1).',
                                   'type': 'array', 'items': STR},
                     'unit': {'description': 'Linux: the systemd system unit the process runs '
                              'in, from its cgroup (section 7.1).', **STR},
                     'pod': {'description': '[D] The pod the process runs in, as the node\'s '
                             'kubelet names it (a node service, section 6.29); its exe is a '
                             'path inside the container.',
                             'type': 'object', 'additionalProperties': False,
                             'required': ['cluster', 'namespace', 'serviceAccount', 'pod',
                                          'podUid', 'container'],
                             'properties': {'cluster': STR, 'namespace': STR,
                                            'serviceAccount': STR, 'pod': STR, 'podUid': STR,
                                            'container': STR, 'image': STR,
                                            'imageDigest': {'type': 'string',
                                                            'pattern': '^sha256:[0-9a-f]{64}$'},
                                            'exeHash': {'type': 'string',
                                                        'pattern': '^[0-9a-f]{64}$'}}},
                     'container': {'description': '[D] The Docker container the process runs '
                                   'in, as the host\'s Docker Engine names it (a Docker host\'s '
                                   'service, section 6.34); its exe is a path inside the '
                                   'container.',
                                   'type': 'object', 'additionalProperties': False,
                                   'required': ['host', 'project', 'service', 'containerId',
                                                'name'],
                                   'properties': {'host': STR, 'project': STR, 'service': STR,
                                                  'containerId': {'type': 'string',
                                                                  'pattern': '^[0-9a-f]{64}$'},
                                                  'name': STR, 'image': STR,
                                                  'imageDigest': {'type': 'string',
                                                                  'pattern':
                                                                  '^sha256:[0-9a-f]{64}$'},
                                                  'exeHash': {'type': 'string',
                                                              'pattern': '^[0-9a-f]{64}$'}}}}},
    'keyId': {'description': 'An approver key id (section 9.2): 16 bytes in lower-case hex.',
              'type': 'string', 'pattern': '^[0-9a-f]{32}$'},
    'signature': {'description': 'One item of a signature list (section 9.3); an item of an '
                                 'unknown alg is ignored.',
                  'type': 'object', 'required': ['alg', 'keyId', 'sig'],
                  'properties': {'alg': STR, 'keyId': {'$ref': '#/$defs/keyId'},
                                 'sig': {'$ref': '#/$defs/base64'}}},
    'signatures': {'description': 'A signature list: for a recorded approver key, an ed25519 '
                                  'and an ml-dsa-65 item (section 9.3).',
                   'type': 'array', 'minItems': 2, 'items': {'$ref': '#/$defs/signature'}},
    'grant': {'description': 'A grant of the allow list (section 7.3).',
              'type': 'object',
              'required': ['id', 'host', 'subject', 'secret', 'decision', 'created', 'pin',
                           'approver', 'signatures'],
              'properties': {
                  'id': STR, 'host': STR,
                  'subject': {'description': 'exe, script, interpreter, folder, exe-token, '
                              'tsm-run, tsm-get or [B] exe-from, exe-from-extension, '
                              'exe-from-chain (section 7.3).', **STR},
                  'secret': {'description': 'A canonical reference, "store <name>" or "all"; '
                             '[B] "ssh-key [host <fingerprints>] [forward] <target>" for the '
                             'ssh-agent (section 7.6).', **STR},
                  'decision': {'enum': ['allow', 'never', 'confirm']},
                  'created': {'$ref': '#/$defs/timestamp'},
                  'lastUsed': {'$ref': '#/$defs/timestamp'},
                  'pin': {'$ref': '#/$defs/pin'}, 'approver': STR,
                  'expires': {'$ref': '#/$defs/timestamp'},
                  'unit': {'description': 'Only while the program runs in this systemd unit '
                           '(section 7.3; signed as tsm-grant-v3).', **STR},
                  'signatures': {'$ref': '#/$defs/signatures'}}},
    'revocation': {'description': 'A signed revocation (section 9.4).',
                   'type': 'object',
                   'required': ['host', 'grantId', 'revoked', 'approver', 'signatures'],
                   'properties': {'host': STR, 'grantId': STR,
                                  'revoked': {'$ref': '#/$defs/timestamp'}, 'approver': STR,
                                  'signatures': {'$ref': '#/$defs/signatures'}}},
    'approvalRecord': {'description': 'A signed approval record in tsm.grants/<host>: the '
                                      'answer to a waiting approval code (section 9.4).',
                       'type': 'object',
                       'required': ['host', 'code', 'decision', 'approver', 'created',
                                    'signatures'],
                       'properties': {'host': STR,
                                      'code': {'type': 'string', 'pattern': '^[A-Z2-7]{10}$'},
                                      'decision': {'$ref': '#/$defs/decision'}, 'approver': STR,
                                      'created': {'$ref': '#/$defs/timestamp'},
                                      'signatures': {'$ref': '#/$defs/signatures'}}},
    'layout': {'description': 'Where a server\'s vaults and control files live (section '
                          '6.14): L1 per_server, L2 per_type, L3 separate_control, L4 '
                          'all_servers, L0 beside_primary.',
               'enum': ['per_server', 'per_type', 'separate_control', 'all_servers',
                        'beside_primary']},
    'route': {'description': 'How a server sends a waiting request or its audit (section '
                         '6.14), in this order: the approval link, the approvers\' relay '
                         'mailboxes, its control location (writable servers), or none.',
              'enum': ['link', 'relay', 'control', 'no_route']},
    'tokenReach': {'description': 'What a server\'s own GitHub token reaches (section 6.14), '
                                  'never the token.',
                   'type': 'object', 'required': ['repositories', 'readOnly'],
                   'properties': {'repositories': {'type': 'array', 'items': STR},
                                  'readOnly': BOOL,
                                  'expires': {'$ref': '#/$defs/timestamp'}}},
    'serviceVersions': {
        'description': '[D] The versions a service runs (section 6.32): the service, the '
                       'protocol, its features and the state versions it reads (6.31); an '
                       'enrollment request from before names state as one integer for all.',
        'type': 'object',
        'properties': {
            'service': {'type': 'string'},
            'protocol': {'type': 'integer', 'minimum': 0},
            'features': {'type': 'array', 'items': {'type': 'string'}},
            'state': {'oneOf': [
                {'type': 'integer', 'minimum': 0},
                {'type': 'object',
                 'properties': {'container': {'type': 'integer', 'minimum': 0},
                                'hostKeys': {'type': 'integer', 'minimum': 0},
                                'groupKeys': {'type': 'integer', 'minimum': 0}}}]}}},
    'controlState': {'description': 'A server\'s control location as its status reports it '
                                    '(section 6.14).',
                     'type': 'object',
                     'required': ['location', 'layout', 'readOnly', 'routes'],
                     'properties': {
                         'location': {'description': 'The control location\'s locator.',
                                      **STR},
                         'layout': {'$ref': '#/$defs/layout'}, 'readOnly': BOOL,
                         'routes': {'description': 'The routes it has now.',
                                    'type': 'array', 'items': {'$ref': '#/$defs/route'}},
                         'token': {'$ref': '#/$defs/tokenReach'},
                         'warnings': {'type': 'array', 'items': {
                             'enum': ['control_beside_primary', 'token_writes',
                                      'token_reaches_primary']}}}},
    'serverMail': {'description': 'The plaintext of a package a server puts into an '
                                  'approver\'s relay mailbox, sealed with age to the '
                                  'approver\'s slot key (section 6.14).',
                   'type': 'object', 'required': ['version', 'host', 'kind', 'sent'],
                   'properties': {
                       'version': {'const': 1}, 'host': STR,
                       'kind': {'enum': ['waiting', 'withdrawn', 'audit', 'enroll']},
                       'sent': {'$ref': '#/$defs/timestamp'},
                       'waiting': {'description': 'kind waiting: the tsm-waiting-v1 signed '
                                   'object (section 7.5), base64.', **STR},
                       'approvalIds': {'description': 'kind withdrawn: the requests answered '
                                       'or expired.', 'type': 'array', 'items': STR},
                       'entries': {'description': 'kind audit: the chain entries (section '
                                   '7.7).', 'type': 'array', 'items': {'type': 'object'}},
                       'heads': {'description': 'kind audit: the signed heads.',
                                 'type': 'array', 'items': {'type': 'object'}},
                       'request': {'description': 'kind enroll: an enrollment request '
                                   '(section 6.27), its JSON text; host is the enrolling '
                                   'machine\'s device name.', **STR}}},
    'keyChange': {'description': 'A key-change statement, signed by the old and the new '
                                 'approver key (section 9.4).',
                  'type': 'object',
                  'required': ['device', 'oldKeyId', 'newKeyId', 'newEd25519', 'newMlDsa65',
                               'time', 'signatures'],
                  'properties': {'device': STR, 'oldKeyId': {'$ref': '#/$defs/keyId'},
                                 'newKeyId': {'$ref': '#/$defs/keyId'},
                                 'newEd25519': {'$ref': '#/$defs/base64_32'},
                                 'newMlDsa65': {'$ref': '#/$defs/base64'},
                                 'time': {'$ref': '#/$defs/timestamp'},
                                 'signatures': {'type': 'array', 'minItems': 4,
                                                'items': {'$ref': '#/$defs/signature'}}}},
}

# (op, endpoint, direction, phase, description, required, properties)
# direction: c2s client to service, s2c service to client, a2s admin to
# service, s2a service to admin; [D] on a tsm server's store (section 6.17)
# d2s device to server, s2d, and its owner requests (6.18) o2s, s2o; a tunnel's
# registration s2r (server to relay) and r2d (relay to device, 6.22); on the approval link (section 9.7) a2h approver
# to host, h2a host to approver, both either side. `also` names further
# endpoints a message is used on with the same members.
MESSAGES = []
# Messages whose members come in alternative sets: each set is required in
# full and exactly one is present (a oneOf of required lists).
ALTERNATIVES = {}


def message(op, endpoint, direction, phase, description, required=(), also=(), **properties):
    MESSAGES.append((op, endpoint, direction, phase, description, list(required), list(also),
                     properties))


# ---- client endpoint (section 5) ----------------------------------------
message('hello', 'client', 'c2s', 'A', 'The first frame of a client connection.',
        ['protocol', 'client'],
        protocol={'type': 'integer', 'minimum': 1}, client=ref('clientInfo'),
        token={'description': 'Windows: the text of client.token.', **ref('base64_32')},
        clientToken=ref('base64_32'),
        features={'description': '[B] The optional features the client takes (section 8).',
                  'type': 'array', 'items': STR, 'uniqueItems': True})
message('welcome', 'client', 's2c', 'A', 'The answer to hello.',
        ['protocol', 'service', 'features', 'host', 'platform'],
        protocol={'type': 'integer', 'minimum': 1},
        service={'type': 'object', 'required': ['version'], 'properties': {'version': STR}},
        features={'type': 'array', 'items': STR, 'uniqueItems': True},
        host=STR, platform=ref('platform'))
GET_FIELDS = dict(ref=ref('reference'), dimensions=ref('dimensions'),
                  field={'type': 'string', 'minLength': 1})
PURPOSE = {'description': '[D] Why the values are read, one line of at most 512 bytes: '
           'shown in the approval prompt and written to the audit with each reference, '
           'never used to decide (section 5.2).', 'type': 'string', 'minLength': 1}
message('get', 'client', 'c2s', 'A', 'Read one secret.', ['id', 'ref'],
        id=ref('id'), **GET_FIELDS, wait=BOOL, timeoutMs=INT0, wantClientToken=BOOL,
        command=STR, purpose=PURPOSE)
VALUE_FIELDS = dict(
    value=STR, encoding={'enum': ['utf8', 'base64']},
    entry={'type': 'object', 'required': ['store', 'uuid', 'source', 'fetchedAt'],
           'properties': {'store': ref('storeName'), 'uuid': ref('uuid'),
                          'source': ref('source'), 'fetchedAt': ref('timestamp'),
                          'realm': {'description': '[D] The realm it was read in '
                                    '(section 4.8), when the client takes realms.',
                                    **ref('realmName')}}},
    bound={'type': 'object', 'propertyNames': ref('dimensionName'),
           'additionalProperties': STR},
    version={'type': 'object', 'required': ['modified', 'revision'],
             'properties': {'modified': ref('timestamp'), 'revision': STR}},
    expires=ref('timestamp'), derived={'enum': ['aws', 'github']},
    clientToken=ref('base64_32'))
VALUE_REQUIRED = ['value', 'encoding', 'entry', 'bound', 'version']
message('value', 'client', 's2c', 'A', 'The answer to get: the value and where it came from.',
        ['id', *VALUE_REQUIRED], id=ref('id'), **VALUE_FIELDS)
message('getMany', 'client', 'c2s', 'A', 'Read several secrets under one approval.',
        ['id', 'refs'], id=ref('id'),
        refs={'type': 'array', 'minItems': 1, 'maxItems': 256,
              'items': {'type': 'object', 'required': ['ref'], 'properties': GET_FIELDS}},
        wait=BOOL, timeoutMs=INT0, command=STR, purpose=PURPOSE,
        profile={'description': '[D] The environment profile whose values these are '
                 '(section 5.9), believed only from the service\'s own tsm.',
                 'type': 'object', 'required': ['ref', 'digest'],
                 'properties': {'ref': STR,
                                'dims': {'type': 'object', 'additionalProperties': STR},
                                'digest': {'type': 'string', 'pattern': '^[0-9a-f]{64}$'}}})
ERROR_FIELDS = dict(kind=ref('errorKind'), message={'type': 'string', 'maxLength': 1024},
                    details={'type': 'object'})
message('values', 'client', 's2c', 'A', 'The answer to getMany, results in request order.',
        ['id', 'results'], id=ref('id'),
        results={'type': 'array', 'items': {'oneOf': [
            {'type': 'object', 'required': ['op', *VALUE_REQUIRED],
             'properties': {'op': {'const': 'value'}, **VALUE_FIELDS}},
            {'type': 'object', 'required': ['op', 'kind', 'message'],
             'properties': {'op': {'const': 'error'}, **ERROR_FIELDS}}]}})
message('progress', 'client', 's2c', 'A', 'A request started waiting.', ['id', 'pending'],
        id=ref('id'), pending={'enum': ['unlock', 'approval']},
        approvalCode={'type': 'string', 'pattern': '^[A-Z2-7]{10}$'})
message('error', 'any', 's2c', 'A', 'A request failed, or a connection is refused.',
        ['kind', 'message'], id=ref('id'), **ERROR_FIELDS)
message('getFile', 'client', 'c2s', 'B', 'Read an attachment or typed key as binary chunks.',
        ['id', 'ref'], id=ref('id'), **GET_FIELDS, wait=BOOL, timeoutMs=INT0, command=STR,
        purpose=PURPOSE)
message('file', 'client', 's2c', 'B', 'The start of a getFile answer.', ['id', 'name', 'size'],
        id=ref('id'), name=STR, size=INT0)
message('end', 'client', 's2c', 'B', 'The end of a getFile answer, after its binary chunks.',
        ['id', 'sha256'], id=ref('id'), sha256={'type': 'string', 'pattern': '^[0-9a-f]{64}$'})
message('match', 'client', 'c2s', 'B', 'Logins matching a page (browser host, helpers) '
        'or a file (helpers, feature fileKeys).',
        ['id'], id=ref('id'), url=STR,
        fileKey={'description': '[D] The helpers, feature fileKeys: the logins of this file '
                 '(rule file, section 5.7) in place of a page\'s.', **ref('fileKey')},
        frameUrl=STR,
        userName={'description': 'Only this user\'s logins.', **STR},
        pick={'description': 'The helpers: one login of the host, decided by the grants or '
              'picked by the user (section 5.5).', **BOOL},
        wait=BOOL, timeoutMs=INT0)
message('matches', 'client', 's2c', 'B', 'The answer to match: candidates, never a value.',
        ['id', 'candidates'], id=ref('id'),
        candidates={'type': 'array', 'items': {
            'type': 'object', 'required': ['entryId', 'title', 'userName', 'matchedUrl', 'hasTotp'],
            'properties': {'entryId': STR, 'title': STR, 'userName': STR, 'matchedUrl': STR,
                           'hasTotp': BOOL,
                           'realm': {'description': '[D] The realm of the entry, to a client '
                                     'that named the feature realms on a device with further '
                                     'realms (section 6.15); a further realm\'s entryId is '
                                     'prefixed <realm>:.', **STR}}}})
message('propose', 'client', 'c2s', 'B', 'A login for the app to save (browser host, helpers).',
        ['id', 'password'], id=ref('id'), url=STR,
        fileKey={'description': '[D] The helpers, feature fileKeys: the file the password '
                 'opens (section 5.7), in place of url; title names the file.',
                 **ref('fileKey')},
        title=STR, userName=STR, password=STR,
        toModify={'description': '[D] With fileKey: the password to modify the file, kept '
                  'as OfficeModifyPassword.', **BOOL},
        wait=BOOL, timeoutMs=INT0)
ALTERNATIVES['match'] = [['url'], ['fileKey']]
ALTERNATIVES['propose'] = [['url', 'userName'], ['fileKey', 'title']]
message('accepted', 'client', 's2c', 'B', 'The answer to propose.', ['id'], id=ref('id'),
        known={'description': 'A helper\'s credential the vaults hold already: not passed '
               'on (DP-52).', **BOOL})
message('rekeyFile', 'client', 'c2s', 'D', 'A helper moves a file key to the file\'s new key '
        '(feature fileKeys, section 5.5).', ['id', 'fromKey', 'toKey'], id=ref('id'),
        fromKey=ref('fileKey'), toKey=ref('fileKey'))
message('rekeyed', 'client', 's2c', 'D', 'The answer to rekeyFile.', ['id', 'entries'],
        id=ref('id'),
        entries={'description': 'How many entries now carry toKey in place of fromKey.',
                 **INT0})
GENERATION_KINDS = ['password', 'random', 'ed25519', 'rsa', 'ec', 'ssh', 'pgp',
                    'android-keystore', 'x509-self-signed', 'release-key']
message('generate', 'client', 'c2s', 'D', 'An entry whose value the service makes (feature '
        'generate, section 5.10): never answered with the value.',
        ['id', 'ref', 'kind', 'purpose'], id=ref('id'),
        ref={'description': 'The entry: a path reference without a field.',
             **ref('reference')},
        kind={'enum': GENERATION_KINDS},
        params={'description': 'The kind\'s parameters (section 5.10); absent ones take '
                'their defaults.', 'type': 'object'},
        dimensions={'description': 'The entry is the overlay of these values.',
                    'type': 'object', 'additionalProperties': STR},
        purpose={'description': 'Why, one line of at most 512 bytes.', 'type': 'string',
                 'minLength': 1},
        replace={'description': 'A new value of the entry there, the old one in its '
                 'history.', **BOOL},
        wait=BOOL, timeoutMs=INT0)
PUBLIC_PART = {'description': 'The public half of a key pair.', 'type': 'object',
               'required': ['format', 'value'],
               'properties': {'format': {'enum': ['spki-pem', 'openssh', 'pgp', 'x509-pem',
                                                     'tsm-release-key']},
                              'value': STR}}
message('generated', 'client', 's2c', 'D', 'The answer to generate: the reference, never '
        'the value.', ['id', 'ref', 'store', 'uuid', 'replaced'], id=ref('id'),
        ref=ref('reference'), store=ref('storeName'),
        uuid={'type': 'string', 'pattern': '^[0-9a-f]{32}$'},
        replaced={'description': 'Whether an existing entry got a new value.', **BOOL},
        public=PUBLIC_PART)
REQUESTED_FIELD = {'type': 'object', 'required': ['name'],
                   'properties': {'name': STR,
                                  'kind': {'enum': ['text', 'secret', 'file']},
                                  'label': STR, 'hint': STR}}
message('entry.request', 'client', 'c2s', 'D', 'An entry with the fields named and empty, '
        'marked requested, for the user to fill (feature requests, section 5.11).',
        ['id', 'ref', 'fields', 'purpose'], id=ref('id'),
        ref={'description': 'The entry: a path reference without a field.',
             **ref('reference')},
        fields={'type': 'array', 'minItems': 1, 'maxItems': 32, 'items': REQUESTED_FIELD},
        dimensions={'type': 'object', 'additionalProperties': STR},
        purpose={'description': 'Why, one line of at most 512 bytes.', 'type': 'string',
                 'minLength': 1},
        wait=BOOL, timeoutMs=INT0)
message('entry.requested', 'client', 's2c', 'D', 'The answer to entry.request: never a value.',
        ['id', 'ref', 'store', 'uuid', 'link', 'existed'], id=ref('id'),
        ref=ref('reference'), store=ref('storeName'),
        uuid={'type': 'string', 'pattern': '^[0-9a-f]{32}$'},
        link={'description': 'tsm-entry:<store>/~<uuid> (with a further realm\'s prefix).',
              'type': 'string', 'pattern': '^tsm-entry:'},
        existed={'description': 'Whether the entry was there already (its values kept).',
                 **BOOL})
message('entry.state', 'client', 'c2s', 'D', 'Which fields of an entry are set, never a value '
        '(section 5.11).', ['id', 'ref'], id=ref('id'), ref=ref('reference'),
        dimensions={'type': 'object', 'additionalProperties': STR},
        fields={'description': 'The names to report; default the requested fields.',
                'type': 'array', 'maxItems': 32, 'items': STR},
        wait=BOOL, timeoutMs=INT0)
message('entry.fields', 'client', 's2c', 'D', 'The answer to entry.state: set or empty per '
        'field, never a value.', ['id', 'ref', 'store', 'uuid', 'fields'], id=ref('id'),
        ref=ref('reference'), store=ref('storeName'),
        uuid={'type': 'string', 'pattern': '^[0-9a-f]{32}$'},
        fields={'type': 'object', 'additionalProperties': {'enum': ['set', 'empty']}},
        requested={'description': 'The entry\'s marker, when a program requested it.',
                   'type': 'object', 'required': ['program', 'purpose', 'at'],
                   'properties': {'program': STR, 'client': STR, 'purpose': STR, 'at': STR}})
FINGERPRINT = {'description': 'tsmfp1: and HMAC-SHA-256 in lower-case hex (section 5.12).',
               'type': 'string', 'pattern': '^tsmfp1:[0-9a-f]{64}$'}
CONTEXT = {'description': 'What the fingerprints are for, one line of 1 to 256 bytes.',
           'type': 'string', 'minLength': 1}
FINGERPRINT_ENTRY = {'type': 'object', 'required': ['store', 'uuid'],
                     'properties': {'store': ref('storeName'), 'uuid': ref('uuid'),
                                    'realm': ref('realmName')}}
VERSION = {'type': 'object', 'required': ['modified', 'revision'],
           'properties': {'modified': ref('timestamp'), 'revision': STR}}
message('fingerprint', 'client', 'c2s', 'D', 'Fingerprints of values in a context, never a '
        'value (feature fingerprints, section 5.12).', ['id', 'refs', 'context'], id=ref('id'),
        refs={'type': 'array', 'minItems': 1, 'maxItems': 256,
              'items': {'type': 'object', 'required': ['ref'], 'properties': GET_FIELDS}},
        context=CONTEXT, wait=BOOL, timeoutMs=INT0, purpose=PURPOSE)
message('fingerprints', 'client', 's2c', 'D', 'The answer to fingerprint, results in request '
        'order.', ['id', 'context', 'results'], id=ref('id'), context=CONTEXT,
        results={'type': 'array', 'items': {'oneOf': [
            {'type': 'object', 'required': ['op', 'ref', 'fingerprint', 'entry', 'version'],
             'properties': {'op': {'const': 'fingerprint'}, 'ref': ref('reference'),
                            'fingerprint': FINGERPRINT, 'entry': FINGERPRINT_ENTRY,
                            'version': VERSION}},
            {'type': 'object', 'required': ['op', 'kind', 'message'],
             'properties': {'op': {'const': 'error'}, **ERROR_FIELDS}}]}})
message('fingerprint.compare', 'client', 'c2s', 'D', 'Whether a copy is the same value as a '
        'reference\'s, in a context (section 5.12).', ['id', 'ref', 'context', 'candidate'],
        id=ref('id'), **GET_FIELDS, context=CONTEXT,
        candidate={'description': 'The copy: text, or bytes in base64; at most 1 MiB.', **STR},
        encoding={'enum': ['utf8', 'base64']}, wait=BOOL, timeoutMs=INT0, purpose=PURPOSE)
message('fingerprint.compared', 'client', 's2c', 'D', 'The answer to fingerprint.compare: '
        'never a value.', ['id', 'ref', 'same', 'fingerprint', 'entry', 'version'],
        id=ref('id'), ref=ref('reference'), same=BOOL, fingerprint=FINGERPRINT,
        entry=FINGERPRINT_ENTRY, version=VERSION)
message('config.get', 'client', 'c2s', 'D', 'The plain fields of a configuration entry '
        '(feature config, section 5.13), without a prompt.', ['id', 'ref'], id=ref('id'),
        ref=ref('reference'), dimensions=ref('dimensions'), wait=BOOL, timeoutMs=INT0,
        purpose=PURPOSE)
message('config', 'client', 's2c', 'D', 'The answer to config.get: plain fields only.',
        ['id', 'ref', 'store', 'uuid', 'fields', 'version'], id=ref('id'), ref=ref('reference'),
        store=ref('storeName'), uuid={'type': 'string', 'pattern': '^[0-9a-f]{32}$'},
        fields={'type': 'object', 'additionalProperties': STR}, version=VERSION)
message('vaults.list', 'client', 'c2s', 'D', 'The vaults this device serves, their kinds and '
        'environments (feature vaults, section 5.14).', ['id'], id=ref('id'),
        realm=ref('realmName'), wait=BOOL, timeoutMs=INT0)
message('vaults', 'client', 's2c', 'D', 'The answer to vaults.list: names, kinds and dimension '
        'values, no entry and no value.', ['id', 'items'], id=ref('id'),
        items={'type': 'array', 'items': {
            'type': 'object', 'required': ['store', 'kind', 'dimensions', 'securityProfile'],
            'properties': {'store': ref('storeName'), 'realm': ref('realmName'),
                           'kind': {'enum': ['personal', 'shared', 'system', 'development']},
                           'dimensions': {'type': 'object', 'additionalProperties': {
                               'type': 'array', 'items': STR}},
                           'securityProfile': {'enum': ['production', 'dev-server',
                                                        'dev-workstation']}}}})
B64URL = {'type': 'string', 'pattern': r'^[A-Za-z0-9_-]*$'}
message('passkeys', 'client', 'c2s', 'C', 'The passkeys of a page (browser host).',
        ['id', 'url', 'rpId'], id=ref('id'), url=STR, rpId=STR,
        allowCredentials={'description': 'Only these credential ids (base64url).',
                          'type': 'array', 'items': B64URL},
        wait=BOOL, timeoutMs=INT0)
message('passkeyCandidates', 'client', 's2c', 'C', 'The answer to passkeys: never a key.',
        ['id', 'candidates'], id=ref('id'),
        candidates={'type': 'array', 'items': {
            'type': 'object', 'required': ['entryId', 'title', 'userName', 'credentialId'],
            'properties': {'entryId': STR, 'title': STR, 'userName': STR,
                           'credentialId': B64URL,
                           'realm': {'description': '[D] The realm of the passkey (section '
                                     '6.15), as in matches.', **STR}}}})
message('passkeyGet', 'client', 'c2s', 'C', 'A sign-in signed with the passkey picked.',
        ['id', 'url', 'rpId', 'entryId', 'clientDataHash'], id=ref('id'), url=STR, rpId=STR,
        entryId=STR, clientDataHash=B64URL)
message('passkeyAssertion', 'client', 's2c', 'C', 'The answer to passkeyGet: a signature.',
        ['id', 'credentialId', 'authenticatorData', 'signature'], id=ref('id'),
        credentialId=B64URL, authenticatorData=B64URL, signature=B64URL, userHandle=B64URL)
message('passkeyCreate', 'client', 'c2s', 'C', 'A new passkey, once the user confirms.',
        ['id', 'url', 'rpId', 'userId', 'userName', 'algorithms'], id=ref('id'), url=STR,
        rpId=STR, userId=B64URL, userName=STR, displayName=STR,
        algorithms={'description': 'COSE algorithms in the site\'s order.',
                    'type': 'array', 'items': {'type': 'integer'}},
        excludeCredentials={'type': 'array', 'items': B64URL}, wait=BOOL, timeoutMs=INT0)
message('passkeyCreated', 'client', 's2c', 'C', 'The answer to passkeyCreate.',
        ['id', 'credentialId', 'authenticatorData', 'attestationObject', 'publicKey',
         'publicKeyAlgorithm'], id=ref('id'), credentialId=B64URL, authenticatorData=B64URL,
        attestationObject=B64URL, publicKey=B64URL, publicKeyAlgorithm={'type': 'integer'})
DIMS_MAP = {'type': 'object', 'additionalProperties': STR}
message('profile.resolve', 'client', 'c2s', 'D', 'The plan of an environment profile '
        '(section 5.9): never a value.', ['id', 'profile'], id=ref('id'),
        profile=ref('reference'), dims=DIMS_MAP, wait=BOOL, timeoutMs=INT0)
message('profile.plan', 'client', 's2c', 'D', 'The answer to profile.resolve: the variables '
        'with their references, deliveries and the overlays that won, never a value.',
        ['id', 'profile', 'dimensions', 'variables', 'digest'], id=ref('id'),
        profile=STR, dimensions=DIMS_MAP,
        variables={'type': 'array', 'maxItems': 256, 'items': {
            'type': 'object',
            'required': ['name', 'reference', 'delivery', 'profile', 'entry', 'bound'],
            'properties': {
                'name': {'type': 'string', 'pattern': '^[A-Za-z_][A-Za-z0-9_]{0,127}$'},
                'reference': STR, 'delivery': {'enum': ['env', 'file', 'pipe']},
                'profile': STR,
                'entry': {'type': 'object', 'required': ['store', 'path', 'uuid'],
                          'properties': {'store': STR, 'path': STR, 'uuid': STR}},
                'bound': DIMS_MAP}}},
        entry={'type': 'object'},
        digest={'type': 'string', 'pattern': '^[0-9a-f]{64}$'})
# The profile's own description (a member named as message()'s parameter).
MESSAGES[-1][7]['description'] = STR

# ---- admin endpoint (section 6) -----------------------------------------
# The admin features offered in `challenge` and taken in `auth` / `claim`.
ADMIN_FEATURES = {
    'description': 'The admin features offered (challenge) or taken (auth, claim): '
                   '`chunked`, chunked members (section 2.7); `identity`, the identity '
                   'exchange (section 6.1), offered only.',
    'type': 'array', 'items': STR}
IDENTITY_CHANGE = {
    'description': 'A statement of a replaced identity key: `from` signed `to`.',
    'type': 'object', 'required': ['from', 'to', 'signature'],
    'properties': {'from': ref('base64'), 'to': ref('base64'), 'signature': ref('base64')}}
message('identify', 'admin', 'a2s', 'A',
        'The admin asks the service to prove which service it is, before auth or claim.',
        ['clientNonce'], clientNonce=ref('base64_32'))
message('identity', 'admin', 's2a', 'A',
        'The service\'s identity key, this connection\'s one-time key and the signature '
        'over the exchange (section 6.1).',
        ['publicKey', 'oneTimeKey', 'signature'], publicKey=ref('base64'),
        oneTimeKey=ref('base64'), signature=ref('base64'),
        changes={'type': 'array', 'maxItems': 8, 'items': IDENTITY_CHANGE})
message('challenge', 'admin', 's2a', 'A', 'The first frame of an admin connection.',
        ['serviceNonce', 'serviceStart', 'protocol', 'service'],
        serviceNonce=ref('base64_32'), serviceStart=ref('epochMs'),
        protocol={'type': 'integer', 'minimum': 1},
        service={'type': 'object', 'required': ['version'], 'properties': {'version': STR}},
        features=ADMIN_FEATURES)
message('auth', 'admin', 'a2s', 'A', 'The admin proves it holds the admin key.',
        ['adminNonce', 'mac', 'client'], adminNonce=ref('base64_32'), mac=ref('base64_32'),
        client=ref('clientInfo'), features=ADMIN_FEATURES)
message('authed', 'admin', 's2a', 'A', 'The service proves it holds the admin key.',
        ['mac2'], mac2=ref('base64_32'))
message('claim', 'admin', 'a2s', 'A',
        'Sent instead of auth by an admin without the key: the master password sealed to '
        'the one-time key of the identity exchange (section 6.2).',
        ['sealed', 'client'],
        sealed={'type': 'object', 'required': ['kem', 'nonce', 'ciphertext'],
                'additionalProperties': False,
                'properties': {'kem': ref('base64'), 'nonce': ref('base64'),
                               'ciphertext': ref('base64')}},
        client=ref('clientInfo'), features=ADMIN_FEATURES)
message('claimed', 'admin', 's2a', 'A', 'The new admin key after a successful claim.',
        ['adminKey'], adminKey=ref('base64_32'))
message('ok', 'admin', 's2a', 'A', 'An admin request succeeded; the members its request '
        'names in section 6.3 come with it, else nothing.',
        ['id'], also=['link'], id=ref('id'),
        revision={'description': 'save, vault.move, vault.add, vault.create, '
                  'vault.recipients.set, history.resolve: the revision the file has now '
                  '(section 6.4).', 'type': 'string'},
        merged={'description': 'save only: the app\'s copy was merged with what was there; '
                'the app reads the file again (section 6.4).', 'const': True},
        pending={'description': 'save only: the remote could not take the file and it waits '
                 'in memory as a change not written (section 6.4).', 'const': True},
        store={'description': 'vault.add, vault.create, vault.relocate: the store listed '
               '(section 6.3).', **ref('storeName')},
        location={'description': 'vault.move, vault.add, vault.create, vault.relocate, '
                  'vault.dropCopy: the vault\'s locator now (section 6.3).', 'type': 'string'},
        previous={'description': '[D] vault.relocate: the locator the vault had, where its '
                  'old copy stays when kept (section 6.4).', 'type': 'string'},
        keptSource={'description': '[D] vault.relocate: whether the old copy was kept for '
                    'vault.dropCopy (section 6.4).', **BOOL},
        slotSecret={'description': '[D] confidential.escrow on the link: the server\'s slot '
                    'secret, 32 bytes in base64 (section 6.11).', **STR},
        keyService={'description': '[D] serverRealm.keys: the server\'s answer (key.done or '
                    'key.listed, section 6.33).', 'type': 'object'},
        realms={'description': '[D] serverRealm.list, serverRealm.create, serverRealm.adopt: the client\'s '
                'realms on the server (section 6.20).',
                'type': 'array', 'items': ref('realmRow')},
        heads={'description': '[D] serverRealm.adopt: the heads the server found (section 6.20).',
               'type': 'array', 'items': ref('storeHead')},
        repository={'description': '[D] serverRealm.adopt, serverRealm.useServer, serverRealm.serverOnly: '
                    'the adopted repository, owner/name (section 6.20).', **STR},
        realm={'description': '[D] serverRealm.useServer: the realm, tsm:<server>/<client>/'
               '<realm> (section 6.20); realm.add, realm.create, invite.redeem, '
               'invite.import: the realm\'s local name (section 6.15).', **STR},
        uid={'description': '[D] realm.create: the new realm\'s uid (section 6.15).',
             'type': 'string', 'pattern': r'^[a-z2-7]{26}$'},
        client={'description': '[D] invite.redeem, invite.import: the client on the server '
                '(section 6.19).', **ref('storeId')},
        server={'description': '[D] invite.redeem, invite.import: the server\'s public '
                'address (section 6.19).', **STR},
        words={'description': '[D] invite.redeem, invite.import: the server identity key\'s '
               'words, to compare (section 6.1).', **STR},
        giver={'description': '[D] realm.pair: the giving device.', **STR},
        vaults={'description': '[D] realm.pair: the vaults the bundle carried.',
                'type': 'array', 'items': ref('storeName')},
        serverMode={'description': '[D] realm.pair: the realm is in server mode (left locked '
                    'until its key file is written).', **BOOL},
        serverRealm={'description': '[D] realm.pair: the tsm server realm joined (section '
                     '9.8).', 'type': 'object', 'required': ['address', 'client', 'realm'],
                     'properties': {'address': STR, 'client': ref('storeId'),
                                    'realm': ref('storeId')}},
        storeLists={'description': '[D] pair.record: the server realm\'s device lists the '
                    'device went into (section 9.8).', **INT0},
        restart={'description': '[D] realm.default: whether the service stops to be started '
                 'again, serving the new default as itself (section 6.15).', **BOOL},
        backup={'description': '[D] realm.default: the folder the states were copied to '
                'first (section 6.15).', **STR},
        on={'description': '[D] serverRealm.useServer: whether this device uses the server now '
            '(section 6.20).', **BOOL},
        serverOnly={'description': '[D] serverRealm.serverOnly: whether the realm is server-only '
                    'now (section 6.20).', **BOOL},
        revoke={'description': '[D] serverRealm.serverOnly: the devices whose own GitHub access '
                'the user revokes on GitHub (section 6.20).',
                'type': 'array', 'items': {
                    'type': 'object', 'required': ['device'],
                    'properties': {'device': STR,
                                   'githubAuth': {'enum': ['app', 'token']},
                                   'githubTokenExpires': ref('timestamp')}}},
        adopted={'description': '[D] serverRealm.adopted: the repositories of the realm\'s '
                 'primary adopted by a tsm server, each with its devices\' states (section '
                 '6.20).', 'type': 'array', 'items': {
                     'type': 'object',
                     'required': ['repository', 'server', 'client', 'realm', 'primary',
                                  'serverOnly', 'viaServer', 'parallelAccess', 'devices'],
                     'properties': {
                         'repository': STR, 'server': STR, 'client': ref('storeId'),
                         'realm': ref('storeId'), 'adopted': ref('timestamp'),
                         'primary': {'description': 'The realm\'s primary is in it.', **BOOL},
                         'serverOnly': BOOL,
                         'viaServer': {'description': 'This device reaches it through the '
                                       'server.', **BOOL},
                         'parallelAccess': {'description': 'A device may still write the '
                                            'repository directly (not server-only, a '
                                            'device direct or unknown).', **BOOL},
                         'devices': {'type': 'array', 'items': {
                             'type': 'object', 'required': ['device', 'state'],
                             'properties': {
                                 'device': STR, 'platform': STR, 'self': BOOL,
                                 'state': {'description': 'server: through the server; '
                                           'direct: the repository itself; unknown: its '
                                           'record never said.',
                                           'enum': ['server', 'direct', 'unknown']}}}}}}},
        candidates={'description': '[D] serverRealm.adopted: the GitHub repositories of the '
                    'primary\'s list not adopted yet, the primary\'s first (section 6.20).',
                    'type': 'array', 'items': STR},
        migration={'description': '[D] serverRealm.migrate: the server\'s store.migration '
                   '(section 6.20).', **ref('migration')},
        name={'description': '[C] inbox.put: the package name, <date>-<random>.age '
              '(section 6.4).', 'type': 'string'},
        conflicts={'description': 'history.resolve: the conflict records the merge wrote '
                   '(section 6.3).', 'type': 'integer', 'minimum': 0},
        nextUnlock={'description': 'settings.set, link.settings.set: the settings that apply '
                    'at the next unlock (section 6.3).', 'type': 'array', 'items': STR})
SEALED = {'description': 'Sealed under the connection\'s bundle key like a bundle, the '
          'associated data naming the message and the field (section 6.4).',
          'type': 'object', 'required': ['nonce', 'ciphertext'],
          'properties': {'nonce': ref('base64'), 'ciphertext': ref('base64')}}
message('unlock', 'admin', 'a2s', 'A', 'Open the primary file and the stores (phase A), or '
        'a vault with a sealed key bundle (phase B), or with the quick unlock\'s sealed PIN or '
        'token (the manager app only).', ['id'], id=ref('id'),
        password=STR, keyFile=ref('base64'),
        outerKey={'description': 'The primary\'s repository key, or a format-2 primary\'s '
                  'recovery key, from the emergency sheet, where this device does not hold '
                  'it (section 6.4).', **STR},
        vault=STR,
        bundle={'type': 'object', 'required': ['nonce', 'ciphertext'],
                'properties': {'nonce': ref('base64'), 'ciphertext': ref('base64')}},
        pin={'description': 'The quick unlock\'s PIN (section 6.4).', **SEALED},
        quick={'description': 'The quick unlock\'s token the biometric releases '
               '(section 6.4).', **SEALED})
message('quickUnlock.set', 'admin', 'a2s', 'A', 'Seal the primary\'s keys under a PIN in the '
        'service\'s memory and turn the PIN\'s switch on (the manager app only).',
        ['id', 'pin'], id=ref('id'), pin=SEALED)
message('quickUnlock.token', 'admin', 'a2s', 'A', 'Seal the primary\'s keys under a new token '
        'for the biometric (the manager app only).', ['id'], id=ref('id'))
message('quickToken', 'admin', 's2a', 'A', 'The answer to quickUnlock.token: the token, sealed.',
        ['id', 'token'], id=ref('id'), token=SEALED)
message('quickUnlock.remove', 'admin', 'a2s', 'A', 'Forget the PIN (its switch off) and/or the '
        'token (the manager app only).', ['id'], id=ref('id'), pin=BOOL, token=BOOL)
message('unlockStore', 'admin', 'a2s', 'A', 'Open a store that has its own password.',
        ['id', 'store', 'password'], id=ref('id'), store=ref('storeName'), password=STR,
        keyFile=ref('base64'))
message('lock', 'admin', 'a2s', 'A', 'Lock: clear every secret from memory.', ['id'], id=ref('id'),
        completely={'description': 'Also end the quick unlock (section 6.4).', **BOOL})
message('shutdown', 'admin', 'a2s', 'A', 'Lock and stop the service.', ['id'], id=ref('id'))
REWRITTEN = {'description': 'The branch was rewritten without a compaction: the head of the '
             'rewritten branch, until the manager app answers with history.resolve (section 6.4).',
             'type': 'object', 'required': ['head'], 'properties': {'head': STR}}
KEY_CHANGED = {'description': '[C] Served from a copy under the old key, read-only: another '
               'device re-keyed the store and its new key is not listed here yet (section 6.4).',
               'type': 'boolean'}
WAIT_REASON = {'description': 'Why an unavailable store waits for its remote while no copy '
               'of it is held (section 6.3).', 'enum': ['offline', 'token_expired']}
ROLLBACK = {'description': 'With rolled_back: the version of the vault this device has seen '
            'and the older one found (section 6.8).',
            'type': 'object', 'required': ['known', 'found'],
            'properties': {'known': INT0, 'found': INT0}}
SECURITY_PROFILE = {'description': 'A device security profile (section 6.12).',
                    'enum': ['production', 'dev-server', 'dev-workstation']}
SIGNED_PROFILE = {'description': 'The statement tsm-profile-v1 that set the device\'s security '
                  'profile, signed by that approver (sections 6.12, 9.4).',
                  'type': 'object',
                  'required': ['device', 'profile', 'approver', 'set', 'signatures'],
                  'properties': {'device': STR, 'profile': SECURITY_PROFILE, 'approver': STR,
                                 'set': ref('timestamp'), 'signatures': ref('signatures')}}
NAMED_VAULT = {'type': 'object', 'required': ['name', 'locator'],
               'properties': {'name': ref('storeName'), 'locator': STR}}
GRANT_FILTER = {'description': 'A grant selection (section 7.3, TomSecretsGrantFilter): every '
                'member given must hold; none selects every grant.',
                'type': 'object',
                'properties': {'hosts': {'type': 'array', 'items': STR},
                               'hostsIn': {'description': 'Address ranges (CIDR) a device\'s '
                                           'recorded addresses fall in.',
                                           'type': 'array', 'items': STR},
                               'labels': {'type': 'array', 'items': STR},
                               'kinds': {'type': 'array', 'items': STR},
                               'program': {'description': 'A program path prefix.', **STR},
                               'secret': STR, 'store': ref('storeName'),
                               'decisions': {'type': 'array', 'items': {
                                   'enum': ['allow', 'never', 'confirm']}},
                               'approver': STR, 'createdBefore': ref('timestamp'),
                               'unusedSince': ref('timestamp'), 'neverUsed': BOOL,
                               'expiringWithinDays': INT0, 'pinned': BOOL, 'pinBroken': BOOL,
                               'text': STR}}
GRANT_TARGET = {'type': 'object', 'required': ['host', 'grantId'],
                'properties': {'host': STR, 'grantId': STR}}
# [D] A tsm: vault's mirror on GitHub (section 6.17).
MIRROR_STATE = {'description': '[D] The vault\'s mirror on GitHub (section 6.17): current, '
                'pending (a push waits for the next refresh), serving (the vault is served '
                'from it read-only while its server is down), refused (older than this '
                'device has seen) or unreadable, with the version and why.',
                'type': 'object', 'required': ['locator', 'state'],
                'properties': {'locator': STR,
                               'state': {'enum': ['current', 'pending', 'serving',
                                                  'refused', 'unreadable']},
                               'version': INT0, 'reason': STR, 'at': ref('timestamp')}}
STORE_STATUS = {'type': 'object', 'required': ['name', 'state', 'source', 'notPushed'],
                'properties': {'name': ref('storeName'), 'state': ref('storeState'),
                               'source': ref('source'), 'fetchedAt': ref('timestamp'),
                               'backend': ref('backend'),
                               'via': {'description': '[D] server: a github: store this '
                                       'device reaches through a tsm server (section 6.20).',
                                       'const': 'server'},
                               'parallelAccess': {'description': '[D] Its realm still lets '
                                                  'devices write the repository directly '
                                                  '(section 6.20).', 'const': True},
                               'notPushed': INT0, 'rewritten': REWRITTEN,
                               'keyChanged': KEY_CHANGED, 'reason': WAIT_REASON,
                               'rollback': ROLLBACK, 'mirror': MIRROR_STATE}}
HOST_KEYS_STATE = {'description': 'A server\'s key file state (section 6.11): current, '
                   'offline (served from the copy held; fetchedAt when that copy was read), '
                   'refused or unavailable, with the reason, its version and writer.',
                   'type': 'object', 'required': ['state'],
                   'properties': {'state': STR, 'reason': STR, 'version': INT0,
                                  'writer': STR, 'fetchedAt': ref('timestamp')}}
HOST_STATE = {'type': 'object', 'required': ['host', 'received', 'connected', 'stores'],
              'properties': {'host': STR,
                             'received': {'description': 'When the host last sent its '
                                          'state over the approval link.',
                                          **ref('timestamp')},
                             'connected': {'description': 'Whether its approval link is '
                                           'open now (else the state is as of received).',
                                           **BOOL},
                             'hostKeys': HOST_KEYS_STATE,
                             'control': ref('controlState'),
                             'stores': {'type': 'array', 'items': STORE_STATUS}}}
EXPIRING_KEY = {'type': 'object', 'required': ['kind', 'key', 'expiresAt', 'daysLeft'],
                'properties': {'kind': {'enum': ['github_token', 'vault_keys',
                                                 'approver_key', 'link_key',
                                                 'github_app', 'member_key',
                                                 'certificate', 'pgp_key',
                                                 'secret_age', 'server_token']},
                               'key': STR, 'vault': ref('storeName'),
                               'expiresAt': ref('timestamp'),
                               'daysLeft': {'type': 'integer'}}}
GITHUB_APP_STATE = {'enum': ['not_configured', 'signed_out', 'pending', 'signed_in',
                             'sign_in_again']}
AGENT_ENDPOINT = {'description': '[B] The ssh-agent endpoint while it runs (section 7.6).',
                  'type': 'object',
                  'properties': {'socket': STR, 'pipe': STR}}
SSH_USE = {'description': '[B] An ssh-agent signature: the key, the destination, the purpose '
           '(section 7.6).',
           'type': 'object', 'required': ['key', 'keyType', 'forwarded', 'purpose'],
           'properties': {'key': STR, 'keyType': STR, 'title': STR, 'host': STR,
                          'hostNames': {'type': 'array', 'items': STR},
                          'forwarded': BOOL,
                          'purpose': {'enum': ['userauth', 'sshsig', 'other']},
                          'namespace': STR}}
# [D] A split view of a tsm server vault (section 6.21).
SPLIT_VIEW = {
    'realm': ref('realmName'),
    'server': {'description': 'The tsm server\'s identity fingerprint.',
               **ref('fingerprint')},
    'client': ref('storeId'),
    'serverRealm': {'description': 'The realm on the server.', **ref('storeId')},
    'vault': {'description': 'The vault\'s path, or * for the whole realm (its tree heads).',
              'anyOf': [ref('vaultPath'), {'const': '*'}]},
    'store': {'description': 'The store of this device whose vault it is.', **STR},
    'held': {'description': 'The blob of the copy of it this device verified last and '
             'serves.', **ref('blob')},
    'stores': {'description': 'For the whole realm (*): the stores of this device in it.',
               'type': 'array', 'items': STR},
    'reason': {'description': 'fork: two heads of one version with different blobs; '
               'inconsistent: tree heads of one size with different roots, or no consistency '
               'proof between them; missing: a head or the tree head not in the log, or not '
               'signed by the pinned key; rolled_back: a smaller tree than one verified.',
               'enum': ['fork', 'inconsistent', 'missing', 'rolled_back']},
    'heads': {'description': 'The conflicting heads: device-signed heads, the server\'s '
              'write records, or tree heads.',
              'type': 'array',
              'items': {'anyOf': [ref('signedHead'), ref('storeHead'), ref('treeHead')]}},
    'raised': ref('timestamp'),
    'resolved': BOOL,
}
# [D] A tsm server realm's alert (section 6.17): the store_alert event and
# status.storeAlerts.
STORE_ALERT = {
    'realm': ref('realmName'),
    'kind': {'enum': ['outside_write', 'suspended', 'migrating', 'revoked',
                      'audit_broken']},
    'vault': ref('vaultPath'), 'store': STR, 'message': STR,
    'server': ref('fingerprint'), 'address': STR, 'client': ref('storeId'),
    'serverRealm': ref('storeId'), 'blob': ref('blob'), 'seen': ref('timestamp'),
    'problem': {'enum': ['gap', 'reordered', 'changed', 'bad_head']},
    'seq': INT0, 'at': ref('timestamp'),
}
message('status', 'admin', 'a2s', 'A', 'Ask for the service state.', ['id'], id=ref('id'))
_CVM_PCR = r'pcr([0-9]|1[0-9]|2[0-3]):[0-9a-f]{64}'
CVM_STATE = {'description': 'A confidential VM\'s launch measurement state: SEV-SNP '
                          'measurement:<96 hex>, TDX mrtd:<96 hex> with any of rtmr0 to '
                          'rtmr2; under Azure\'s paravisor the vTPM\'s PCRs pcr<n>:<64 hex> '
                          '(SHA-256), after either or alone (section 6.11).',
             'type': 'string',
             'pattern': r'^((measurement:[0-9a-f]{96}|mrtd:[0-9a-f]{96}( rtmr[0-2]:[0-9a-f]{96})*)'
                        r'( ' + _CVM_PCR + r')*|' + _CVM_PCR + r'( ' + _CVM_PCR + r')*)$'}
CVM_PLATFORM = {'enum': ['sev-snp', 'tdx', 'azure-snp', 'azure-tdx']}
PROTECTION = {'description': 'How the identity key\'s secret is protected, weakest first '
              '(section 6.11).',
              'enum': ['file', 'user', 'signature', 'tpm', 'system', 'confidential',
                       'measured']}
ADMIN_RISK = {'description': 'The acknowledgement of the admin-breach warning (section 6.11).',
              'type': 'object', 'required': ['acknowledged', 'by', 'level', 'vaults'],
              'properties': {'acknowledged': {'const': True}, 'by': STR,
                             'at': ref('timestamp'), 'level': PROTECTION,
                             'vaults': {'type': 'array', 'items': STR},
                             'warning': {'enum': ['standard', 'strong']}}}
message('statusReport', 'admin', 's2a', 'A', 'The answer to status.',
        ['id', 'locked', 'lockMode', 'protocol', 'service', 'mode', 'stores', 'admins',
         'hardening'],
        id=ref('id'), locked=BOOL, lockMode={'enum': ['a', 'b', 'c']},
        realm={'description': '[D] The realm reported (section 6.15).', **ref('realmName')},
        host={'description': 'The device it runs as (section 6.11).', **STR},
        realms={'description': '[D] Every realm of the device, from the default realm\'s '
                'status only (section 6.15).',
                'type': 'array', 'items': ref('realmInfo')},
        mode={'description': 'primary, or server in server mode (section 6.11).',
              'enum': ['primary', 'server']},
        notReady={'description': 'Why the service does not serve yet (sections 6.31, '
                  '6.32): draining, locked, in server mode key_file:<state> or no_route; '
                  'absent when it is ready. tsm status --ready and /ready answer by it.',
                  'type': 'string'},
        hostKeys={'description': 'Server mode: its key file (section 6.11), where it is and '
                  'its state.',
                  'type': 'object', 'required': ['locator'],
                  'properties': {'locator': STR, 'state': STR, 'reason': STR,
                                 'version': INT0, 'writer': STR,
                                 'fetchedAt': {'type': 'string', 'format': 'date-time',
                                               'description': 'With state offline: when '
                                               'the cached copy was read from the remote.'}}},
        control={'description': 'Server mode: its control location, layout, read-only flag, '
                 'routes and token reach (section 6.14).', **ref('controlState')},
        securityProfile={'description': 'While unlocked: this device\'s security profile '
                         '(section 6.12), the approver that set it and when, the security.* '
                         'settings looser than it (ignored), and in server mode a vault its '
                         'key file names that it may not serve (refused).',
                         'type': 'object', 'required': ['profile'],
                         'properties': {'profile': SECURITY_PROFILE, 'approver': STR,
                                        'set': ref('timestamp'),
                                        'ignored': {'type': 'array', 'items': STR},
                                        'refused': STR}},
        audit={'description': 'While unlocked: this device\'s audit chain (section 7.7): its '
               'last entry, the last one a signed head covers, the last one an approver '
               'acknowledged.',
               'type': 'object', 'required': ['seq', 'signedSeq', 'acked'],
               'properties': {'seq': INT0, 'signedSeq': INT0, 'acked': INT0,
                              'signedAt': ref('timestamp')}},
        slotKey={'description': '[C] This device\'s slot public key (section 6.6).',
                 **ref('base64')},
        slotKeyId={'description': '[C] Its key id: the first 8 bytes of its SHA-256, hex.',
                   'type': 'string', 'pattern': '^[0-9a-f]{16}$'},
        protocol={'type': 'integer', 'minimum': 1},
        service={'type': 'object', 'required': ['version', 'start'],
                 'properties': {'version': STR, 'start': ref('epochMs')}},
        versions={'description': '[D] The versions it runs (section 6.32).',
                  **ref('serviceVersions')},
        state={'description': '[D] Its state versions (section 6.31) and, after a migration '
               'not yet confirmed by a good start, where it came from.',
               'type': 'object', 'required': ['versions'],
               'properties': {
                   'versions': {'type': 'object',
                                'additionalProperties': {'type': 'integer', 'minimum': 0}},
                   'migratedFrom': {
                       'type': 'object', 'required': ['service', 'stateVersion', 'backups',
                                                      'olderReads', 'rollback'],
                       'properties': {
                           'service': STR,
                           'stateVersion': {'type': 'object', 'additionalProperties':
                                            {'type': 'integer', 'minimum': 0}},
                           'at': ref('timestamp'), 'backups': INT0, 'olderReads': BOOL,
                           'rollback': STR}}}},
        identity={'description': 'The service\'s identity key (section 6.1).',
                  'type': 'object', 'required': ['fingerprint', 'words', 'since'],
                  'properties': {'fingerprint': {'type': 'string',
                                                 'pattern': '^[0-9a-f]{64}$'},
                                 'words': STR, 'since': ref('timestamp'),
                                 'kept': {'enum': ['keychain', 'dpapi', 'system', 'tpm',
                                                   'measured', 'file']},
                                 'protection': PROTECTION,
                                 'adHocSigned': {'description': 'A macOS service whose '
                                                 'keychain item trusts an ad-hoc '
                                                 'signature (section 6.11).', **BOOL},
                                 'enclave': {'description': '[D] A service in a Nitro '
                                             'enclave (section 6.11): the PCRs its '
                                             'attestation names, and the images its key '
                                             'file expects.',
                                             'type': 'object', 'required': ['pcrs'],
                                             'properties': {
                                                 'pcrs': {'type': 'string', 'pattern': r'^pcr\d{1,2}:[0-9a-f]{96}( pcr\d{1,2}:[0-9a-f]{96})*$'},
                                                 'current': {'type': 'string', 'pattern': r'^pcr\d{1,2}:[0-9a-f]{96}( pcr\d{1,2}:[0-9a-f]{96})*$'},
                                                 'currentVersion': STR,
                                                 'next': {'type': 'string', 'pattern': r'^pcr\d{1,2}:[0-9a-f]{96}( pcr\d{1,2}:[0-9a-f]{96})*$'},
                                                 'nextVersion': STR,
                                                 'expected': BOOL}},
                                 'confidential': {'description': '[D] A server on a '
                                                  'confidential VM (section 6.11): its '
                                                  'platform, and who released its slot '
                                                  'key when.',
                                                  'type': 'object',
                                                  'required': ['platform'],
                                                  'properties': {
                                                      'platform': {'enum': ['sev-snp', 'tdx']},
                                                      'releasedBy': STR,
                                                      'releasedAt': ref('timestamp')}}}},
        quickUnlock={'description': 'The quick unlock (section 6.4): never a key or a PIN.',
                     'type': 'object',
                     'required': ['pin', 'pinArmed', 'token', 'attemptsLeft'],
                     'properties': {'pin': BOOL, 'pinArmed': BOOL, 'token': BOOL,
                                    'attemptsLeft': INT0, 'until': ref('timestamp')}},
        adminRisk={'description': 'Server mode, unlocked (section 6.11): the vaults it '
                   'serves and its protection level now, the acknowledgement its operator '
                   'gave on the machine, and whether one is due.',
                   'type': 'object', 'required': ['needed', 'vaults', 'level'],
                   'properties': {'needed': BOOL,
                                  'reason': {'enum': ['unacknowledged', 'vaults', 'level']},
                                  'vaults': {'type': 'array', 'items': STR},
                                  'level': PROTECTION, 'acknowledgement': ADMIN_RISK}},
        stores={'type': 'array', 'items': STORE_STATUS}, admins=INT0,
        hardening={'type': 'object', 'additionalProperties': BOOL},
        hardeningWarnings={'description': 'Server mode (section 6.11): what the process '
                           'lacks, warnings only; a production server refuses to unlock '
                           'without core_dumps and attach.',
                           'type': 'array', 'items': {
                               'type': 'object', 'required': ['kind', 'message'],
                               'properties': {
                                   'kind': {'enum': ['core_dumps', 'attach', 'memory_lock',
                                                     'swap', 'identity_store',
                                                     'identity_signature']},
                                   'message': STR, 'limit': INT0,
                                   'areas': {'type': 'array', 'items': STR}}}},
        keepsUnwritten={'description': 'While unlocked: whether a save the remote cannot take '
                        'waits in memory (the offline cache off; section 6.4).',
                        'type': 'boolean'},
        offlineCacheRemoved={'description': 'When this start applied the in-memory default to '
                             'device settings stored before it and deleted their offline cache.',
                             **ref('timestamp')},
        expiring={'type': 'array', 'items': EXPIRING_KEY},
        push={'description': '[D] While unlocked: this device\'s subscriptions to the '
              'realms of its tsm server vaults (section 6.17).',
              'type': 'array', 'items': {
                  'type': 'object',
                  'required': ['address', 'client', 'serverRealm', 'state', 'pushes'],
                  'properties': {
                      'address': STR, 'server': ref('fingerprint'),
                      'client': ref('storeId'), 'serverRealm': ref('storeId'),
                      'state': {'enum': ['connecting', 'connected', 'reconnecting',
                                         'refused', 'revoked']},
                      'admin': BOOL, 'since': ref('timestamp'), 'reason': STR,
                      'pushes': INT0}}},
        storeAlerts={'description': '[D] While unlocked: the alerts of tsm server realms '
                     'since the unlock, as the store_alert event names them (section '
                     '6.17), the newest last.',
                     'type': 'array', 'items': {'type': 'object',
                                                'required': ['realm', 'kind'],
                                                'properties': STORE_ALERT}},
        splitViews={'description': '[D] While unlocked: the open split views of tsm '
                    'server vaults (section 6.21), as the split_view event names them.',
                    'type': 'array',
                    'items': {'type': 'object',
                              'required': ['realm', 'server', 'client', 'serverRealm',
                                           'vault', 'reason', 'heads', 'raised'],
                              'properties': SPLIT_VIEW}},
        links={'description': '[C] The approval links while unlocked (section 9.7): the hosts '
               'this device approves for and the approvers of this host, with their state.',
               'type': 'array', 'items': {
                   'type': 'object', 'required': ['device', 'role', 'state'],
                   'properties': {
                       'device': STR, 'role': {'enum': ['host', 'approver']},
                       'state': {'enum': ['connected', 'waiting', 'connecting', 'unreachable']},
                       'via': {'enum': ['address', 'relay']}, 'reason': STR}}},
        remoteAdmin={'description': 'Remote admin of a standalone service (section 6.9).',
                     'type': 'object', 'required': ['devices'],
                     'properties': {'listen': STR, 'address': STR, 'devices': INT0}},
        agent=AGENT_ENDPOINT,
        github={'description': '[B] The GitHub App sign-in (section 6.3 github.app).',
                'type': 'object', 'required': ['state'],
                'properties': {'state': GITHUB_APP_STATE, 'login': STR}},
        browser={'description': '[B] A development build only (section 5.5): whether it '
                 'admits the browser extension\'s development build now.',
                 'type': 'object', 'required': ['developmentBuild', 'developmentExtension'],
                 'properties': {'developmentBuild': {'const': True},
                                'developmentExtension': BOOL}})
message('reload', 'admin', 'a2s', 'A', 'Fetch and reopen the stores now.', ['id'], id=ref('id'))
message('vaultKeys', 'admin', 'a2s', 'A', 'Get the keys of the open vaults for editing.',
        ['id'], id=ref('id'), stores={'type': 'array', 'items': ref('storeName')})
message('vaultKeySet', 'admin', 's2a', 'A', 'The answer to vaultKeys.', ['id', 'stores'],
        id=ref('id'),
        unserved={'description': 'The further vaults the primary lists that this machine does '
                  'not serve (section 6.4): editable by name, never served to clients.',
                  'type': 'array', 'items': {
                      'type': 'object', 'required': ['store', 'location'],
                      'properties': {'store': ref('storeName'), 'location': STR}}},
        stores={'type': 'array', 'items': {
            'type': 'object', 'required': ['store', 'location', 'keys'],
            'properties': {'store': ref('storeName'), 'location': STR,
                           'served': {'description': 'false for a vault this machine does '
                                      'not serve, opened for editing only (section 6.4).',
                                      'type': 'boolean'},
                           'keys': {'description': 'The store key material (section 6.4): '
                                    'its master password, key file and repository outer key, '
                                    'each when the store has one; for a vault opened with an '
                                    'OS unlock bundle (phase B) its composite key in place of '
                                    'the password and the key file.',
                                    'type': 'object',
                                    'properties': {'password': STR,
                                                   'keyFile': ref('base64'),
                                                   'outerKey': {
                                                       'description': 'The outer key '
                                                       'text (section 6.6): the repository '
                                                       'key, base64; [C] for a format-2 '
                                                       'vault also its recovery public key '
                                                       '(rec:<base64>).', **STR},
                                                   'previousOuterKey': {
                                                       'description': '[C] The old '
                                                       'repository key the .tsmx file keeps '
                                                       'a slot for during a guided '
                                                       'rotation\'s migration period '
                                                       '(section 6.4).',
                                                       **ref('base64')},
                                                   'compositeKey': ref('base64_32')}}}}},
        slots={'description': '[C] What opens and writes a format-2 outer file (section '
               '6.6): this device\'s slot secret, the devices a write carries, and per '
               'vault identity the servers in server mode that serve it (scoped: a write of '
               'that vault carries them too, 6.11).',
               'type': 'object', 'required': ['self', 'devices'],
               'properties': {'self': ref('base64_32'),
                              'devices': {'type': 'array', 'items': ref('base64')},
                              'scoped': {'type': 'object',
                                         'additionalProperties': {
                                             'type': 'array', 'items': ref('base64')}}}})
message('vaultFile', 'admin', 'a2s', 'A', 'Get the copy of a store the service holds, for editing: an open store, or a vault the primary lists that this machine does not serve.',
        ['id', 'store'], id=ref('id'), store=ref('storeName'))
message('vaultFileData', 'admin', 's2a', 'A', 'The answer to vaultFile; a `bytes` over the '
        'answer limit travels as a chunked member (section 2.7), this is the message as read.',
        ['id', 'store', 'location', 'revision', 'bytes'], id=ref('id'), store=ref('storeName'),
        location=STR, revision=STR, bytes=ref('base64'),
        served={'description': 'false for a vault this machine does not serve (section 6.4).',
                'type': 'boolean'})
message('save', 'admin', 'a2s', 'A', 'Hand an edited store file to the service to write; a '
        '`bytes` over the request limit travels as a chunked member (section 2.7), this is '
        'the message as read.',
        ['id', 'store', 'bytes'], id=ref('id'), store=ref('storeName'), bytes=ref('base64'),
        baseRevision=STR,
        keys={'description': 'The primary\'s new keys when its file is re-keyed (section 6.4).',
              'type': 'object', 'required': ['password'],
              'properties': {'password': STR, 'keyFile': ref('base64'),
                             'outerKey': ref('base64'),
                             'previousOuterKey': {
                                 'description': '[C] The old repository key the re-keyed '
                                 'file keeps a second slot for: a guided rotation of the '
                                 'repository key alone (section 6.4).', **ref('base64')}}},
        recipients={'description': '[C] A shared vault\'s recipients file (an age file), '
                    'written beside the re-keyed vault in the same commit: a member removed '
                    '(section 6.4); only with a re-keyed save.', **ref('base64')})
message('vault.move', 'admin', 'a2s', 'A',
        'Add or remove a store\'s outer encryption, moving it (the manager app only).',
        ['id', 'store', 'location', 'bytes', 'keys'], id=ref('id'), store=ref('storeName'),
        location=STR, bytes=ref('base64'), baseRevision=STR,
        keys={'type': 'object', 'required': ['password'],
              'properties': {'password': STR, 'keyFile': ref('base64'),
                             'outerKey': ref('base64')}})
message('vault.remove', 'admin', 'a2s', 'A',
        'Take a further vault off the primary\'s list (the manager app only): its file deleted '
        'or kept, its keys kept for adding it again or forgotten, the repository\'s history cut.',
        ['id', 'store'], id=ref('id'), store=ref('storeName'),
        keepKeys={'description': 'Keep the vault\'s keys in the primary for vault.add.', **BOOL},
        deleteFile={'description': 'Delete the vault\'s file (a github: vault in one commit).',
                    **BOOL},
        cutHistory={'description': 'With deleteFile: cut the repository\'s history to its '
                    'current state (section 6.4).', **BOOL})
message('vaultRemoved', 'admin', 's2a', 'A', 'The answer to vault.remove.',
        ['id', 'store', 'location', 'historyCut'], id=ref('id'), store=ref('storeName'),
        location=STR, historyCut=BOOL,
        historyError={'description': 'Why the history was not cut (the vault is removed).',
                      **STR})
SHARED_KEY = {'description': '[D] A shared vault\'s own key on a tsm server (device '
              'tsm-shared-<8 hex>, seeds base64), never the user\'s realm key; with '
              'serverIdentity (sections 6.4, 6.17).',
              'type': 'object', 'required': ['device', 'seeds'],
              'properties': {'device': {'type': 'string', 'pattern': '^tsm-shared-'},
                             'seeds': ref('base64')}}
message('vault.add', 'admin', 'a2s', 'A',
        'List an existing vault file as a further vault (the manager app only), with its keys '
        'or the keys kept when it was removed.',
        ['id', 'store', 'location'], id=ref('id'), store=ref('storeName'), location=STR,
        keys={'type': 'object',
              'properties': {'password': STR, 'keyFile': ref('base64'),
                             'outerKey': ref('base64')}},
        githubToken={'description': 'The token of a github: vault outside the primary\'s '
                     'repository.', **STR},
        serverIdentity={'description': '[D] With sharedKey: the tsm server\'s identity key '
                        '(base64) the user compared.', **ref('base64')},
        sharedKey=SHARED_KEY)
message('vault.candidates', 'admin', 'a2s', 'A',
        'The vaults that could be added (the manager app only).', ['id'], id=ref('id'))
message('vaultCandidates', 'admin', 's2a', 'A', 'The answer to vault.candidates.',
        ['id', 'vaults', 'unreachable'], id=ref('id'),
        vaults={'type': 'array', 'items': {
            'type': 'object', 'required': ['location', 'name', 'keysKept'],
            'properties': {'location': STR, 'name': STR, 'keysKept': BOOL}}},
        unreachable={'description': 'The repositories GitHub did not answer for.',
                     'type': 'array', 'items': STR})
message('vault.create', 'admin', 'a2s', 'A',
        'Create a further vault beside the primary: the service writes the new file '
        'and lists it in the primary (the manager app only).',
        ['id', 'store', 'location', 'bytes', 'keys'], id=ref('id'), store=ref('storeName'),
        location=STR, bytes=ref('base64'),
        keys={'description': 'The vault\'s keys: its password, key file and repository key; '
                             '[C] a shared vault (with recipients) has no password.',
              'type': 'object',
              'properties': {'password': STR, 'keyFile': ref('base64'),
                             'outerKey': ref('base64')}},
        recipients={'description': '[C] A shared vault\'s recipients file (an age file), '
                    'written beside the new vault (section 6.4).', **ref('base64')},
        githubToken={'description': 'The token of a github: vault outside the primary\'s '
                                    'repository, kept in its entry (section 6.4).',
                     'type': 'string', 'minLength': 1},
        keysDue={'description': 'When the vault\'s key file and repository key are due '
                                'for rotation: its entry\'s Expires (section 6.4).',
                 'type': 'string', 'format': 'date-time'},
        serverIdentity={'description': '[D] A tsm: vault\'s server identity key (base64), '
                        'as the user compared its words: pinned in the vault\'s entry '
                        '(section 6.4).', **ref('base64')},
        sharedKey=SHARED_KEY)
message('vault.relocate', 'admin', 'a2s', 'D',
        'Move a further vault to another backend (file:, github:, tsm:), the file as held: '
        'written at the new place first, then listed there, then the old copy removed '
        'unless kept (section 6.4); from the manager app, or another admin (tsm) with the '
        'master password.',
        ['id', 'store', 'location'], id=ref('id'), store=ref('storeName'), location=STR,
        keepSource={'description': 'Keep the old copy until vault.dropCopy (default true).',
                    **BOOL},
        githubToken={'description': 'The token of a github: target outside the primary\'s '
                     'repository, kept in the entry.', 'type': 'string', 'minLength': 1},
        serverIdentity={'description': 'A tsm: target\'s server identity key (base64), as '
                        'the user compared its words.', **ref('base64')},
        recipients={'description': '[D] A shared vault\'s recipients file (base64) as the app '
                    'wrote it for the new place (its server key set or dropped); default '
                    'the file as it is.', **ref('base64')},
        sharedKey=SHARED_KEY,
        password={'description': 'The master password, from an admin other than the app '
                  'that did not claim the service (section 6.3).', **SEALED})
message('vault.mirror', 'admin', 'a2s', 'D',
        'Set the mirror on GitHub of a tsm: vault (a github: locator), or remove it (null) '
        '(section 6.17): from the manager app, or another admin with the master password.',
        ['id', 'store'], id=ref('id'), store=ref('storeName'),
        mirror={'anyOf': [STR, {'type': 'null'}]},
        password={'description': 'The master password, from an admin other than the app '
                  'that did not claim the service (section 6.3).', **SEALED})
message('vaultMirror', 'admin', 's2a', 'D', 'The answer to vault.mirror: the mirror\'s '
        'state after its first push (absent when removed).', ['id', 'store'],
        id=ref('id'), store=ref('storeName'), mirror=MIRROR_STATE)
message('vault.restoreFromMirror', 'admin', 'a2s', 'D',
        'Restore a tsm: vault\'s server, new or emptied, from its mirror (section 6.17): '
        'the mirror\'s newest version written as a new version; the realm\'s head log '
        'begins again. With location and serverIdentity (both or neither), onto that realm '
        'of another server instead, its old server and keys gone.', ['id', 'store'],
        id=ref('id'), store=ref('storeName'),
        location={'description': '[D] A tsm: locator of a realm on another server (the old '
                  'one and its keys lost): the vault is created there as the client\'s admin and '
                  'its entry moved in the same save of the primary.', 'type': 'string',
                  'pattern': '^tsm:'},
        serverIdentity={'description': '[D] With location: the new server\'s identity key, '
                        'base64, whose words the user compared.', 'type': 'string'},
        password={'description': 'The master password, from an admin other than the app '
                  'that did not claim the service (section 6.3).', **SEALED})
message('vaultRestored', 'admin', 's2a', 'D', 'The answer to vault.restoreFromMirror.',
        ['id', 'store', 'version', 'logRestarted'], id=ref('id'), store=ref('storeName'),
        version=INT0, revision=STR, logRestarted={'const': True},
        location={'description': '[D] The vault\'s new place, when restored onto another '
                  'server.', 'type': 'string'})
message('vault.dropCopy', 'admin', 'a2s', 'D',
        'Remove the copy a vault.relocate left at its old place (section 6.4): only such a '
        'copy; from the manager app, or another admin (tsm) with the master password.',
        ['id', 'location'], id=ref('id'), location=STR,
        password={'description': 'The master password, from an admin other than the app '
                  'that did not claim the service (section 6.3).', **SEALED})
REALM_SERVER = dict(server={'description': 'The tsm server, https://<host>[:<port>] or '
                     'tunnel+https://<relay>/<server>.', **STR},
                     client=ref('storeId'),
                     serverIdentity={'description': 'Its identity key (base64), as the '
                                     'user compared its words.', **ref('base64')})
REALM_REPO_TOKEN = dict(repository={'description': 'owner/name on GitHub.', **STR},
                        token={'description': 'A fine-grained token for it.', **STR})
REALM_PASSWORD = dict(password={'description': 'The master password, from an admin other '
                                'than the app that did not claim the service (section '
                                '6.3).', **SEALED})
message('serverRealm.list', 'admin', 'a2s', 'D', 'The client\'s realms on a tsm server and its '
        'policy, as this device, a client admin (section 6.20); without serverIdentity the key '
        'of a realm of that client this device holds.', ['id', 'server', 'client'],
        id=ref('id'), **REALM_SERVER, **REALM_PASSWORD)
message('serverRealm.keys', 'admin', 'a2s', 'D', 'A tenant key service request on a tsm server '
        '(key.list, key.create, key.disable, key.enable, key.delete, key.rotate, '
        'key.trust.set, key.trust.remove, key.grant.set, key.grant.revoke), signed as this '
        'device, a client admin (section 6.33).',
        ['id', 'server', 'client', 'serverIdentity', 'request'], id=ref('id'), **REALM_SERVER,
        request={'description': 'The client-admin request, {op: key.*, ...}.',
                 'type': 'object', 'required': ['op'],
                 'properties': {'op': {'type': 'string', 'pattern': '^key\\.'}}},
        **REALM_PASSWORD)
message('serverRealm.create', 'admin', 'a2s', 'D', 'Create a realm on a tsm server: local, or '
        'github in a repository with its fine-grained token, which the server checks '
        '(section 6.20).', ['id', 'server', 'client', 'serverIdentity', 'realm'],
        id=ref('id'), **REALM_SERVER, realm=ref('storeId'),
        storage={'enum': ['local', 'github', 'object']}, **REALM_REPO_TOKEN, **REALM_PASSWORD)
message('serverRealm.adopt', 'admin', 'a2s', 'D', 'Adopt a repository the primary knows '
        'vaults in (default the primary\'s) as a github realm of a tsm server, nothing copied; the device lists name a '
        'new realm key, kept in the primary (section 6.20).',
        ['id', 'server', 'client', 'realm', 'token'],
        id=ref('id'), **REALM_SERVER, realm=ref('storeId'),
        deviceRealm={'description': 'The realm of this device it acts in (its primary); '
                     'default the default realm. Its realm is the server\'s (section 6.15).',
                     **ref('realmName')},
        token={'description': 'A fine-grained token for the repository, kept by the server.',
                **STR},
        repository={'description': 'owner/name; default the primary\'s repository.', **STR},
        **REALM_PASSWORD)
message('serverRealm.adopted', 'admin', 'a2s', 'D', 'The repositories of the realm\'s '
        'primary adopted by a tsm server, with each device\'s state, and the repositories not '
        'adopted yet (section 6.20).', ['id'], id=ref('id'))
message('serverRealm.useServer', 'admin', 'a2s', 'D', 'Reach an adopted repository through the '
        'server on this device, or directly again (section 6.20).', ['id'], id=ref('id'),
        repository={'description': 'owner/name; default the primary\'s.', **STR},
        on={'description': 'Default true.', **BOOL}, **REALM_PASSWORD)
message('serverRealm.serverOnly', 'admin', 'a2s', 'D', 'End parallel access to an adopted '
        'repository, or allow it again (section 6.20).', ['id'], id=ref('id'),
        repository={'description': 'owner/name; default the primary\'s.', **STR},
        on={'description': 'Default true.', **BOOL}, **REALM_PASSWORD)
message('serverRealm.migrate', 'admin', 'a2s', 'D', 'Move a realm between github and local '
        'storage; dryRun answers only what is left behind (section 6.20).',
        ['id', 'server', 'client', 'realm', 'storage'],
        id=ref('id'), **REALM_SERVER, realm=ref('storeId'),
        deviceRealm={'description': 'The realm of this device it acts in (its primary); '
                     'default the default realm. Its realm is the server\'s (section 6.15).',
                     **ref('realmName')},
        storage={'enum': ['local', 'github']}, **REALM_REPO_TOKEN, dryRun=BOOL, **REALM_PASSWORD)
message('vault.recipients', 'admin', 'a2s', 'C',
        'Read a shared vault\'s recipients file: of a store, or of the vault at a location '
        'not listed yet, with that repository\'s token (the manager app only).',
        ['id'], id=ref('id'), store=ref('storeName'), location=STR,
        githubToken={'description': 'The token of the repository at location, used for '
                                    'this read only.', 'type': 'string', 'minLength': 1},
        serverIdentity={'description': '[D] For a tsm: location the primary does not list: '
                        'the server\'s identity key (base64) the user compared; read as this '
                        'device, a client admin of the server.', **ref('base64')})
message('recipientsData', 'admin', 's2a', 'C', 'The answer to vault.recipients.',
        ['id', 'location', 'revision', 'bytes'], id=ref('id'), store=ref('storeName'),
        location=STR, revision=STR, bytes=ref('base64'))
message('vault.recipients.set', 'admin', 'a2s', 'C',
        'Write a shared vault\'s recipients file alone: a member added (the manager app only).',
        ['id', 'store', 'bytes'], id=ref('id'), store=ref('storeName'), bytes=ref('base64'),
        baseRevision={'description': 'The revision of the file as read; absent when there is '
                      'none yet.', 'type': 'string'})
INBOX_MEMBER = {'description': 'A member id: the fingerprint of the member key (base32).',
                'type': 'string', 'pattern': '^[a-z2-7]{16,}$'}
INBOX_NAME = {'description': 'A package name: <date>-<random>.age.', 'type': 'string',
              'pattern': '^[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9a-f]{16}[.]age$'}
message('inbox.list', 'admin', 'a2s', 'C',
        'List the packages in the inbox folders beside a shared vault (the manager app only).',
        ['id', 'store'], id=ref('id'), store=ref('storeName'))
message('inbox', 'admin', 's2a', 'C', 'The answer to inbox.list.',
        ['id', 'store', 'files'], id=ref('id'), store=ref('storeName'),
        files={'type': 'array', 'items': {
            'type': 'object', 'required': ['member', 'name', 'revision'],
            'additionalProperties': False,
            'properties': {'member': INBOX_MEMBER, 'name': STR, 'revision': STR}}})
message('inbox.read', 'admin', 'a2s', 'C',
        'Read one package of an inbox folder (the manager app only).',
        ['id', 'store', 'member', 'name'], id=ref('id'), store=ref('storeName'),
        member=INBOX_MEMBER, name=INBOX_NAME)
message('inboxFile', 'admin', 's2a', 'C', 'The answer to inbox.read.',
        ['id', 'store', 'member', 'name', 'revision', 'bytes'], id=ref('id'),
        store=ref('storeName'), member=INBOX_MEMBER, name=INBOX_NAME, revision=STR,
        bytes=ref('base64'))
message('inbox.put', 'admin', 'a2s', 'C',
        'Put one package into the inbox folder of each member (the manager app only).',
        ['id', 'store', 'members', 'bytes'], id=ref('id'), store=ref('storeName'),
        members={'type': 'array', 'minItems': 1, 'items': INBOX_MEMBER},
        bytes=ref('base64'))
message('inbox.delete', 'admin', 'a2s', 'C',
        'Delete packages from the inbox folders: imported, declined or expired '
        '(the manager app only).',
        ['id', 'store', 'files'], id=ref('id'), store=ref('storeName'),
        files={'type': 'array', 'items': {
            'type': 'object', 'required': ['member', 'name'], 'additionalProperties': False,
            'properties': {'member': INBOX_MEMBER, 'name': INBOX_NAME}}})
RELAY_PATH = {'description': 'A path below the relay folder of the repository: relay/...',
              'type': 'string', 'pattern': '^relay(/[A-Za-z0-9][A-Za-z0-9._-]*)+$'}
message('relay.revision', 'admin', 'a2s', 'C',
        'The revision of a folder below relay/ in a github: store\'s repository (the manager '
        'app only).',
        ['id', 'store', 'folder'], id=ref('id'), store=ref('storeName'), folder=RELAY_PATH)
message('relayRevision', 'admin', 's2a', 'C', 'The answer to relay.revision.',
        ['id', 'revision'], id=ref('id'),
        revision={'description': 'The folder\'s revision; null when nothing is there.',
                  'type': ['string', 'null']})
message('relay.list', 'admin', 'a2s', 'C',
        'The files below a folder below relay/ (the manager app only).',
        ['id', 'store', 'folder'], id=ref('id'), store=ref('storeName'), folder=RELAY_PATH)
message('relayFiles', 'admin', 's2a', 'C', 'The answer to relay.list.',
        ['id', 'files'], id=ref('id'),
        files={'description': 'Each file\'s path relative to the folder and its revision.',
               'type': 'object', 'additionalProperties': STR})
message('relay.read', 'admin', 'a2s', 'C', 'One file below relay/ (the manager app only).',
        ['id', 'store', 'path'], id=ref('id'), store=ref('storeName'), path=RELAY_PATH)
message('relayFile', 'admin', 's2a', 'C', 'The answer to relay.read.',
        ['id', 'bytes'], id=ref('id'),
        bytes={'description': 'The file as base64; null when it is not there.',
               'anyOf': [ref('base64'), {'type': 'null'}]})
message('relay.create', 'admin', 'a2s', 'C',
        'Create a file below relay/ in one commit, once (the manager app only).',
        ['id', 'store', 'path', 'bytes'], id=ref('id'), store=ref('storeName'),
        path=RELAY_PATH, bytes=ref('base64'),
        message={'description': 'The commit message.', 'type': 'string'})
message('relay.deleteFolder', 'admin', 'a2s', 'C',
        'Delete a folder below relay/ with its files, in one commit (the manager app only).',
        ['id', 'store', 'folder'], id=ref('id'), store=ref('storeName'), folder=RELAY_PATH)
message('relay.deleteFile', 'admin', 'a2s', 'C',
        'Delete one file below relay/ (the manager app only).',
        ['id', 'store', 'path'], id=ref('id'), store=ref('storeName'), path=RELAY_PATH)
APPROVER_KEY = {'type': 'object', 'required': ['ed25519', 'mlDsa65'],
                'properties': {'ed25519': ref('base64'), 'mlDsa65': ref('base64')}}
LINK_KEY = {'type': 'object', 'required': ['x25519', 'mlKem768'],
            'properties': {'x25519': ref('base64'), 'mlKem768': ref('base64')}}
LINK_RELAY = {'description': '[C] A relay server the approval link may go through: tsm:<url>.',
              'type': 'string', 'pattern': '^tsm:https?://.+$'}
LINK_ID = {'description': '[C] A link id: 8-128 of A-Z a-z 0-9 _ - (128 random bits in '
           'base64url when made).', 'type': 'string', 'pattern': '^[A-Za-z0-9_-]{8,128}$'}
message('pair.identity', 'admin', 'a2s', 'A',
        'This device\'s public keys for a pairing (the manager app only).',
        ['id'], id=ref('id'),
        relay=dict(LINK_RELAY, description='[C] A relay server the approval link may also go '
                   'through: the identity then names it with a fresh link id.'))
message('pairIdentity', 'admin', 's2a', 'A', 'The answer to pair.identity.',
        ['id', 'device', 'approverKey', 'linkKey', 'vaultVersions'], id=ref('id'), device=STR,
        vaultVersions={'description': 'The highest version this device has seen of each '
                       'vault (section 6.8), by vault identity, for the bundle.',
                       'type': 'object', 'additionalProperties': INT0},
        approverKey=APPROVER_KEY, linkKey=LINK_KEY, linkAddress=STR,
        linkRelay=LINK_RELAY, linkId=LINK_ID,
        serviceKey={'description': 'The service\'s public identity key (section 6.1).',
                    **ref('base64')},
        slotKey={'description': '[C] This device\'s slot public key (section 6.6).',
                 **ref('base64')},
        realm={'description': '[D] The uid of the realm the new device pairs into '
               '(sections 6.15, 9.8), absent for a legacy realm: the bundle\'s giverKeys '
               'carry it.', 'type': 'string', 'pattern': r'^[a-z2-7]{26}$'},
        realmName={'description': '[D] This device\'s local name of the realm (section '
                   '9.8): the new device proposes it as its own.', **ref('realmName')},
        serverRealm={'description': '[D] The tsm server realm the realm lives in (section '
                     '9.8): the new device pins the server\'s identity key from it and '
                     'answers with its own store keys.', **ref('pairingServerRealm')})
COMMON['pairingServerRealm'] = {
    'description': '[D] A realm on a tsm server, as a pairing names it (section 9.8).',
    'type': 'object', 'required': ['address', 'identity', 'client', 'realm'],
    'properties': {'address': {'description': 'The server\'s public address (the origin its '
                               'tsm: locators name).', **STR},
                   'identity': {'description': 'Its identity key, base64.',
                                **ref('base64')},
                   'client': ref('storeId'), 'realm': ref('storeId'),
                   'reach': {'description': 'Where the giving device reaches it when not at '
                             'its public address (section 6.22 R2).', **STR}}}
COMMON['pairingStoreKeys'] = {
    'description': '[D] A receiving device\'s own keys for a server realm (section 9.8).',
    'type': 'object', 'required': ['approverKey', 'slotKey'],
    'properties': {'approverKey': APPROVER_KEY, 'slotKey': ref('base64')}}
message('pair.record', 'admin', 'a2s', 'A',
        'Keep what a pairing gave (the manager app only).',
        ['id', 'device', 'tokenKey'], id=ref('id'), device=STR, tokenKey=ref('base64'),
        approver={'type': 'object', 'required': ['approverKey'],
                  'properties': {'approverKey': APPROVER_KEY, 'linkKey': LINK_KEY}},
        host={'type': 'object', 'required': ['linkKey'],
              'properties': {'linkKey': LINK_KEY, 'address': STR}},
        record={'type': 'object',
                'properties': {'platform': STR,
                               'keyIds': {'type': 'array', 'items': STR},
                               'serviceKey': ref('base64'),
                               'slotKey': dict(ref('base64'), description='[C] The new '
                                               'device\'s slot public key (section 6.6).'),
                               'serverMode': {'description': '[C] It pairs as a server in '
                                              'server mode (section 9.8).', **BOOL},
                               'control': {'description': '[C] A server: its control '
                                           'location (section 6.14).', **STR},
                               'layout': ref('layout'),
                               'group': {'description': '[D] A server: the server group it '
                                         'joins (section 6.28, E1); it is added to the '
                                         'group key file and the control location is the '
                                         'group\'s.', **ref('groupId')}}},
        link={'description': '[C] The relay link both sides of the pairing agreed on '
              '(section 9.8): kept with the host and the approver, a channel per direction.',
              'type': 'object', 'required': ['relay', 'linkId'], 'additionalProperties': False,
              'properties': {'relay': LINK_RELAY, 'linkId': LINK_ID}},
        store={'description': '[D] A device paired into a realm on a tsm server (section '
               '9.8): its own store keys go into the realm\'s device lists, into the '
               'client\'s admin list when admin.', 'type': 'object',
               'required': ['approverKey', 'slotKey'],
               'properties': {'approverKey': APPROVER_KEY, 'slotKey': ref('base64'),
                              'admin': BOOL}})
message('keychain.take', 'admin', 'a2s', 'A',
        'Keep the secrets a First run made in the service\'s own keychain, by handle; only '
        'while locked (the manager app only).',
        ['id', 'secrets'], id=ref('id'),
        secrets={'description': 'Handle to value: the First run\'s key files, repository '
                 'keys, container key, GitHub tokens and their expiry, slot key.',
                 'type': 'object', 'minProperties': 1,
                 'propertyNames': {'pattern': r'^tsm\.(key-file|repository-key|device-settings|'
                                   r'github-token|github-token-expiry|slot-key)\..+$'},
                 'additionalProperties': STR})
message('relay.token.set', 'admin', 'a2s', 'C',
        'Keep a relay server\'s instance token in the keychain, for the approval link through '
        'it; no token removes it (the manager app only).',
        ['id', 'relay'], id=ref('id'), relay=LINK_RELAY,
        token={'description': 'The instance token; absent or empty: removed.',
               'type': 'string'})
message('relay.token.list', 'admin', 'a2s', 'C',
        'Which relay servers have an instance token kept (the manager app only).',
        ['id', 'relays'], id=ref('id'), relays={'type': 'array', 'items': STR})
message('relay.put', 'admin', 'a2s', 'C',
        'Put a share into the mailbox of each member on a relay server, with the instance '
        'token kept for it (the manager app only; a shared vault\'s mailbox relay).',
        ['id', 'relay', 'members', 'bytes'], id=ref('id'), relay=LINK_RELAY,
        members={'type': 'array', 'minItems': 1, 'items': INBOX_MEMBER}, bytes=ref('base64'))
message('relayPut', 'admin', 's2a', 'C', 'The answer to relay.put.', ['id', 'name'],
        id=ref('id'), name=INBOX_NAME)
message('relayTokens', 'admin', 's2a', 'C', 'The answer to relay.token.list; never a token.',
        ['id', 'relays'], id=ref('id'),
        relays={'description': 'Each relay asked: whether a token is kept.',
                'type': 'object', 'additionalProperties': BOOL})
DEVICE_CHANGE = {'description': '[C] A device change (section 9.4).', 'type': 'object',
                 'required': ['id', 'action', 'device', 'preparedBy', 'created'],
                 'properties': {'id': STR, 'action': {'enum': ['revoke', 'slot', 'forget']},
                                'device': STR, 'outerKey': ref('base64'),
                                'preparedBy': STR, 'created': ref('timestamp'),
                                'approver': STR,
                                'by': {'enum': ['device', 'masterPassword']},
                                'signatures': ref('signatures')}}
message('device.change', 'admin', 'a2s', 'C',
        'Prepare a device change: revoke a device, set its slot key, forget its record; '
        'approved by another trusted device, or the master password where there is none '
        '(the manager app only).',
        ['id', 'action', 'device'], id=ref('id'),
        action={'enum': ['revoke', 'slot', 'forget']}, device=STR,
        outerKey={'description': 'The slot public key a slot change sets.', **ref('base64')},
        password={'description': 'The master password, where no other device approves.',
                  **SEALED})
message('deviceChange', 'admin', 's2a', 'C', 'The answer to device.change.',
        ['id', 'changeId', 'state'], id=ref('id'), changeId=STR,
        state={'enum': ['pending', 'done']},
        approvers={'type': 'array', 'items': STR})
COMPROMISE_REPORT = {
    'description': '[C] What a compromised device served and could reach, and what '
                   'was done (section 6.13).',
    'type': 'object', 'required': ['device', 'at', 'state'],
    'properties': {
        'device': STR, 'at': ref('timestamp'), 'profile': STR,
        'served': {'type': 'array', 'items': {
            'type': 'object', 'required': ['ref', 'last', 'count'],
            'properties': {'ref': STR, 'entry': STR, 'last': ref('timestamp'),
                           'count': {'type': 'integer', 'minimum': 1},
                           'programs': {'type': 'array', 'items': STR}}}},
        'derived': {'type': 'array', 'items': {
            'type': 'object', 'required': ['ref', 'kind', 'expires'],
            'properties': {'ref': STR, 'kind': STR, 'expires': ref('timestamp'),
                           'entry': STR}}},
        'reachable': {'type': 'array', 'items': ref('storeName')},
        'auditHeld': BOOL, 'incomplete': STR,
        'state': {'enum': ['pending', 'done']},
        'approvers': {'type': 'array', 'items': STR},
        'grantsRevoked': {'type': 'integer', 'minimum': 0},
        'rotations': {'type': 'array', 'items': ref('storeName')},
        'rotationsSkipped': {'type': 'object', 'additionalProperties': STR},
        'marked': {'type': 'array', 'items': STR},
        'markedSkipped': {'type': 'object', 'additionalProperties': STR},
        'sources': {'type': 'array', 'items': STR},
        'githubAuth': {'enum': ['app', 'token']},
        'githubTokenExpires': ref('timestamp'),
        'githubTokenName': {'description': 'A server\'s own token\'s name on GitHub '
                            '(tsm-<host>, section 6.14), the one to delete.', **STR},
        'repositories': {'type': 'array', 'items': STR}}}
message('device.compromised', 'admin', 'a2s', 'C',
        'This device was compromised: revoke it with its grants, links and waiting '
        'requests, report what it served and could reach, start the rotations (the '
        'manager app, or tsm where command-line approvals are on).',
        ['id', 'device', 'password'], id=ref('id'), device=STR, rotate=BOOL, mark=BOOL,
        password={'description': 'The master password, typed again.', **SEALED})
message('deviceCompromised', 'admin', 's2a', 'C', 'The answer to device.compromised.',
        ['id', 'report'], id=ref('id'), report=COMPROMISE_REPORT,
        markdown={'description': 'The report as Markdown.', **STR})
message('host.keys.get', 'admin', 'a2s', 'C',
        'What a server-mode host\'s key file holds (section 6.11; the manager app only).',
        ['id', 'host'], id=ref('id'), host=STR)
message('hostKeys', 'admin', 's2a', 'C', 'The answer to host.keys.get.',
        ['id', 'host', 'exists', 'available'], id=ref('id'),
        host=STR, exists=BOOL,
        version={'description': 'The key file\'s version, when it exists.', **INT0},
        writer={'description': 'The approver that wrote it last.', **STR},
        written=ref('timestamp'),
        vaults={'description': 'The vaults it serves.', 'type': 'array', 'items': NAMED_VAULT},
        approvers={'type': 'array', 'items': STR},
        grants={'description': 'How many grants it holds.', **INT0},
        server={'description': 'Its key file\'s server section (section 6.14), without a '
                'secret.',
                'type': 'object', 'required': ['control', 'layout', 'readOnly', 'relays'],
                'properties': {'control': STR, 'layout': ref('layout'), 'readOnly': BOOL,
                               'relays': {'type': 'array', 'items': STR},
                               'token': ref('tokenReach'),
                               'movedFrom': {'description': 'A move not finished: the old '
                                             'key file, deleted once the server reported '
                                             'the new place.', **STR}}},
        available={'description': 'The vaults the primary lists that it could serve.',
                   'type': 'array', 'items': NAMED_VAULT})
message('host.keys.set', 'admin', 'a2s', 'C',
        'Write the vaults a server-mode host serves into its key file (section 6.11; the '
        'manager app only), or its read-only flag and relays (section 6.14; tsm too, with '
        'the master password).',
        ['id', 'host'], id=ref('id'), host=STR,
        vaults={'description': 'Vault names the primary lists; absent: kept (the manager '
                'app only).', 'type': 'array', 'items': ref('storeName')},
        password={'description': 'The master password (tsm).', **SEALED},
        readOnly={'description': 'The server writes nothing to any repository (section '
                  '6.14).', **BOOL},
        relays={'description': 'The relay servers (tsm:) it may put into; their instance '
                'tokens are taken from this device\'s keychain.',
                'type': 'array', 'items': STR})
message('host.control.move', 'admin', 'a2s', 'C',
        'Move a server\'s control files to a control location of its own (section 6.14).',
        ['id', 'host', 'control', 'layout'], id=ref('id'), host=STR,
        control={'description': 'A github: or file: folder, never the primary\'s.', **STR},
        layout=ref('layout'),
        password={'description': 'The master password (tsm).', **SEALED})
message('host.token.set', 'admin', 'a2s', 'C',
        'Check a server\'s own GitHub token and write it into its key file (section 6.14).',
        ['id', 'host', 'token'], id=ref('id'), host=STR,
        token={'description': 'The token, sealed under the bundle key.', **SEALED},
        allowWrite={'description': 'Take a token that can write for a read-only server.',
                    **BOOL},
        check={'description': 'Check only, write nothing; the host need not be a server '
               'yet (a server being paired).', **BOOL},
        repositories={'description': 'With check: the repositories it must reach.',
                      'type': 'array', 'items': STR},
        readOnly={'description': 'With check: whether the server is read-only (default '
                  'true).', **BOOL},
        password={'description': 'The master password (tsm).', **SEALED})
message('host.adminRisk', 'admin', 'a2s', 'D',
        'Record the acknowledgement of a server\'s admin-breach warning in its device record '
        'and audit it (section 6.11).',
        ['id', 'host', 'adminRisk'], id=ref('id'), host=STR, adminRisk=ADMIN_RISK)
message('host.serverMode', 'admin', 'a2s', 'C',
        'Make a paired host a server: mark its record, move its grants into its key file and '
        'write the vaults chosen (section 6.11).',
        ['id', 'host', 'vaults'], id=ref('id'), host=STR,
        vaults={'type': 'array', 'items': ref('storeName')},
        control={'description': 'Its control location (section 6.14); without it beside the '
                 'primary.', **STR},
        layout=ref('layout'),
        readOnly={'description': 'Its key file\'s read-only flag; default true.', **BOOL},
        password={'description': 'The master password (tsm).', **SEALED})
message('server.switch', 'admin', 'a2s', 'C',
        'Switch this machine into server mode once its key file opens; the service stops '
        'after the answer (section 6.11).',
        ['id'], id=ref('id'),
        password={'description': 'The master password (tsm).', **SEALED})
message('device.profile', 'admin', 'a2s', 'C',
        'Set a device\'s security profile, signed (section 6.12); a development profile with '
        'the master password typed again.',
        ['id', 'device', 'profile'], id=ref('id'), device=STR, profile=SECURITY_PROFILE,
        password={'description': 'The master password, typed again (a development '
                  'profile).', **SEALED})
message('device.change.cancel', 'admin', 'a2s', 'C',
        'Drop a device change that waits for an approval (the manager app only).',
        ['id', 'changeId'], id=ref('id'), changeId=STR)
message('device.changes', 'admin', 'a2s', 'C',
        'The device changes this device prepared that wait (the manager app only).',
        ['id'], id=ref('id'))
message('deviceChanges', 'admin', 's2a', 'C', 'The answer to device.changes.',
        ['id', 'changes'], id=ref('id'),
        changes={'type': 'array', 'items': DEVICE_CHANGE})
message('devicechange.approve', 'admin', 'a2s', 'C',
        'Approve or refuse a device change a paired host asks for (the manager app only).',
        ['id', 'approvalId', 'decision'], id=ref('id'), approvalId=STR,
        decision={'enum': ['approve', 'never']})
message('pair.list', 'admin', 'a2s', 'A', 'The device records (the manager app only).',
        ['id'], id=ref('id'))
message('pairedDevices', 'admin', 's2a', 'A', 'The answer to pair.list.',
        ['id', 'devices'], id=ref('id'),
        devices={'type': 'array', 'items': {
            'type': 'object', 'required': ['device', 'paired', 'keyIds'],
            'properties': {'device': STR, 'platform': STR, 'paired': ref('timestamp'),
                           'pairedBy': STR, 'keyIds': {'type': 'array', 'items': STR},
                           'approverKeyId': STR, 'approverKeySince': ref('timestamp'),
                           'linkKeySince': ref('timestamp'),
                           'revoked': ref('timestamp'),
                           'compromised': dict(ref('timestamp'), description='[C] When '
                                               'it was declared compromised (section '
                                               '6.13).'),
                           'githubAuth': {'enum': ['app', 'token']},
                           'githubTokenExpires': ref('timestamp'),
                           'serviceKey': ref('base64'),
                           'outerKey': dict(ref('base64'), description='[C] The '
                                            'device\'s slot public key (section 6.6).'),
                           'approverKey': APPROVER_KEY,
                           'revocation': DEVICE_CHANGE,
                           'addresses': {'description': '[C] The addresses it wrote into its '
                                         'record at its last sync (section 7.3).',
                                         'type': 'array', 'items': STR},
                           'addressesSeen': ref('timestamp'),
                           'viaServer': {'description': '[D] The adopted repositories it '
                                         'reaches through their tsm server, as it wrote '
                                         'them (section 6.20).',
                                         'type': 'array', 'items': STR},
                           'labels': {'description': '[C] Its device labels (device.label).',
                                      'type': 'array', 'items': STR},
                           'serverMode': {'description': '[C] A server in server mode '
                                          '(section 6.11).', **BOOL},
                           'group': {'description': '[D] A server: the server group it '
                                     'is a member of (section 6.28).',
                                     **ref('groupId')},
                           'heldPrimary': dict(ref('timestamp'), description='[C] A server '
                                               'moved into server mode that held the '
                                               'primary\'s keys before (section 6.11), '
                                               'until a re-keyed save of the primary.'),
                           'servedVaults': {'description': '[C] A server: the vaults its key '
                                            'file gives it (section 6.6).',
                                            'type': 'array', 'items': STR},
                           'securityProfile': SIGNED_PROFILE,
                           'control': {'description': '[C] A server: its control location '
                                       '(section 6.14); absent beside the primary.', **STR},
                           'layout': ref('layout'),
                           'controlMovedFrom': {'description': '[C] A server whose control '
                                                'files moved: the old key file, until the '
                                                'server reported the new place.', **STR},
                           'profile': dict(SECURITY_PROFILE, description='[C] Its security '
                                           'profile as verified (section 6.12): '
                                           'production when unsigned or unknown.'),
                           'adminRisk': ADMIN_RISK,
                           'identityProtection': dict(PROTECTION, description='How its '
                                                      'service protects its identity key, '
                                                      'as it last reported it (section '
                                                      '6.11).')}}})
message('subscribe', 'admin', 'a2s', 'A', 'Start the event stream on this connection.',
        ['id'], id=ref('id'))
message('approve', 'admin', 'a2s', 'A', 'The answer to an approval prompt.',
        ['id', 'approvalId', 'decision', 'secret'], also=['link'], id=ref('id'), approvalId=STR,
        decision=ref('decision'), secret=ref('secretScope'), folder=STR, pin=ref('pin'),
        clientToken=ref('base64'),
        sshHost={'description': '[B] Limit a lasting ssh-agent grant to the destination host.',
                 **BOOL},
        withParent={'description': '[B] Name the client with its parent (exe-from).', **BOOL},
        unit={'description': 'A lasting grant holds only in the systemd unit the client '
              'runs in (section 7.3).', **BOOL},
        image={'description': '[D] For a client in a pod: a lasting grant holds only for '
               'the image digest it runs (default true; section 7.3).', **BOOL},
        program={'description': '[D] For a client in a pod: a lasting grant holds only for '
                 'the program measured (default false; section 7.3).', **BOOL},
        imageSigner={'description': '[D] For a client in a pod whose image the node service '
                     'found signed (podSigner): a lasting grant holds for any image that '
                     'Sigstore signer signs, not one digest (section 6.31).', **BOOL},
        pick={'description': '[B] The entryId picked at a helper\'s pick prompt.', **STR},
        store={'description': '[C] The vault a new passkey is kept in, picked at a '
               'passkeyCreate prompt that names no home (section 5.8).', **STR})
message('approval.redeem', 'admin', 'a2s', 'A', 'Redeem a one-time approval token.',
        ['id', 'token'], id=ref('id'),
        token={'type': 'string', 'pattern': '^[A-Z2-7]{26}$'})
message('approval.issue', 'admin', 'a2s', 'A', 'Have the approver key make a token for a code.',
        ['id', 'host', 'code', 'decision', 'secret'], id=ref('id'), host=STR,
        code={'type': 'string', 'pattern': '^[A-Z2-7]{10}$'}, decision=ref('decision'),
        secret=ref('secretScope'), pin=ref('pin'))
message('approvalToken', 'admin', 's2a', 'A', 'The answer to approval.issue.',
        ['id', 'token'], id=ref('id'), token={'type': 'string', 'pattern': '^[A-Z2-7]{26}$'},
        written={'description': '[C] A server in server mode: the lasting decision was '
                 'written into its key file (section 6.11).', **BOOL})
message('grants.list', 'admin', 'a2s', 'A', 'List the allow list, of one host or all.',
        ['id'], id=ref('id'), host=STR, filter=GRANT_FILTER)
message('grantList', 'admin', 's2a', 'A', 'The answer to grants.list.', ['id', 'grants'],
        id=ref('id'), grants={'type': 'array', 'items': {
            **ref('grant'),
            'properties': {'kind': {'description': '[C] What the grant covers (section 7.3).',
                                    **STR},
                           'pinHolds': {'description': '[C] Whether its pin still holds for '
                                        'the program found now.', **BOOL}}}})
message('grants.add', 'admin', 'a2s', 'A', 'Add a grant (a pre-approval for another host).',
        ['id', 'grant'], id=ref('id'),
        grant={'description': 'The grant without id, created, approver and signatures, '
               'which the service fills in and signs.',
               'type': 'object', 'required': ['host', 'subject', 'secret', 'decision'],
               'properties': {'host': STR,
                              'subject': {'description': 'As a grant\'s (section 7.3), a pod\'s '
                                          'service account included: k8s <cluster>/<namespace>/'
                                          '<serviceAccount>[ image <digest>][ exe <path>]; [D] a '
                                          'sync exception k8s-sync <cluster>/<namespace> '
                                          '(section 6.29: one reference, allow).',
                                          **STR},
                              'secret': {'description': 'As a grant\'s; a reference is made '
                                         'canonical.', **STR},
                              'decision': {'enum': ['allow', 'never', 'confirm']},
                              'pin': ref('pin'),
                              'unit': {'description': 'A systemd unit, name.service: the '
                                       'grant holds only inside it (section 7.3).',
                                       'type': 'string',
                                       'pattern': '^[^/\\s]+[.]service$'},
                              'expires': {'description': '[D] When it ends, after now and '
                                          'within a year (default a year; a sync exception\'s '
                                          'shorter end).', **ref('timestamp')}}})
message('sync.plan', 'admin', 'a2s', 'D',
        'K-D (section 6.29) and L-D (6.30): what a sync controller writes into Kubernetes '
        'Secrets of the namespaces (to kubernetes, with cluster and namespaces) or into a '
        'cloud\'s secret store (to aws-secrets-manager, aws-ssm, gcp-secret-manager, '
        'azure-key-vault, with name), decided by the service (entries with '
        'tsm.sync.<target>; a production secret only under a sync exception).',
        ['id', 'to'], id=ref('id'),
        to={'enum': ['kubernetes', 'aws-secrets-manager', 'aws-ssm', 'gcp-secret-manager',
                     'azure-key-vault']},
        cluster={'description': 'Kubernetes: the cluster\'s name in the sync exceptions.',
                 'type': 'string', 'pattern': '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'},
        name={'description': 'A cloud store: its name in the sync exceptions '
              '(cloud-sync <store>/<name>).',
              'type': 'string', 'pattern': '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'},
        namespaces={'description': 'Kubernetes only: the namespaces synced.',
                    'type': 'array', 'minItems': 1, 'items': {
                        'type': 'string', 'pattern': '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'}},
        have={'description': 'What the target holds of this controller\'s, its path '
              '(<namespace>/<name>, or the cloud secret\'s name) to the version it holds: '
              'those at their version come without values.',
              'type': 'object', 'additionalProperties': STR})
message('syncPlan', 'admin', 's2a', 'D', 'The answer to sync.plan.',
        ['id', 'secrets', 'refused'], id=ref('id'),
        cluster={'description': 'Kubernetes: the cluster.', **STR},
        name={'description': 'A cloud store: its name.', **STR},
        secrets={'type': 'array', 'items': {
            'type': 'object', 'required': ['name', 'reference', 'version'],
            'properties': {
                'namespace': {'description': 'Kubernetes: the namespace.', **STR},
                'name': STR, 'reference': STR,
                'version': {'description': 'The entry\'s last modification.', **STR},
                'single': {'description': 'A cloud store: the secret holds the one value '
                           '(data has the key value), not a JSON object.', **BOOL},
                'unchanged': {'description': 'The target holds this version: no data.',
                              **BOOL},
                'data': {'description': 'Key to its value (utf8 or base64).',
                         'type': 'object', 'additionalProperties': {
                             'type': 'object', 'required': ['value', 'encoding'],
                             'properties': {'value': STR,
                                            'encoding': {'enum': ['utf8', 'base64']}}}}}}},
        refused={'type': 'array', 'items': {
            'type': 'object', 'required': ['reference', 'reason'],
            'properties': {'reference': STR,
                           'reason': {'enum': ['production', 'invalid', 'duplicate']},
                           'target': STR, 'message': STR}}})
message('grants.revoke', 'admin', 'a2s', 'A', 'Revoke a grant of any host.',
        ['id', 'host', 'grantId'], id=ref('id'), host=STR, grantId=STR)
message('grants.revokeMany', 'admin', 'a2s', 'C',
        'Revoke a selection of grants in one write, audited once (section 7.3).',
        ['id', 'grants'], id=ref('id'), grants={'type': 'array', 'items': GRANT_TARGET})
message('grantsRevoked', 'admin', 's2a', 'C', 'The answer to grants.revokeMany.',
        ['id', 'revoked'], id=ref('id'),
        revoked={'type': 'array', 'items': {
            'type': 'object', 'required': ['host', 'grantId', 'delivered'],
            'properties': {'host': STR, 'grantId': STR,
                           'delivered': {'description': 'Sent over the approval link now.',
                                         **BOOL}}}})
message('grants.update', 'admin', 'a2s', 'C',
        'Turn a selection of grants into confirm, or renew or shorten them, in one write '
        '(section 7.3): this host\'s and approved hosts\' grants.',
        ['id', 'grants'], id=ref('id'), grants={'type': 'array', 'items': GRANT_TARGET},
        decision={'const': 'confirm'}, expires=ref('timestamp'))
message('grantsUpdated', 'admin', 's2a', 'C', 'The answer to grants.update.',
        ['id', 'updated', 'refused'], id=ref('id'),
        updated={'type': 'array', 'items': {
            'type': 'object', 'required': ['host', 'grantId', 'delivered'],
            'properties': {'host': STR, 'grantId': STR,
                           'delivered': {'description': 'Sent over the approval link now.',
                                         **BOOL}}}},
        refused={'type': 'array', 'items': {
            'type': 'object', 'required': ['host', 'grantId', 'reason'],
            'properties': {'host': STR, 'grantId': STR, 'reason': STR}}})
message('device.label', 'admin', 'a2s', 'C',
        'Set a device\'s labels in its record, for grant selections (section 7.3).',
        ['id', 'device', 'labels'], id=ref('id'), device=STR,
        labels={'type': 'array', 'items': STR})
message('approvers.cliSwitch', 'admin', 'a2s', 'A', 'Switch command-line approvals on or off.',
        ['id', 'on'], id=ref('id'), on=BOOL)
message('approvals.list', 'admin', 'a2s', 'A', 'List the requests waiting on this host.',
        ['id'], id=ref('id'))
message('approvalList', 'admin', 's2a', 'A', 'The answer to approvals.list.',
        ['id', 'approvals'], id=ref('id'),
        approvals={'type': 'array', 'items': {
            'type': 'object', 'required': ['approvalId', 'host', 'identity', 'refs'],
            'properties': {'approvalId': STR, 'host': STR, 'identity': ref('identity'),
                           'refs': {'type': 'array', 'items': ref('reference')},
                           'approvalCode': STR,
                           'route': {'description': 'On a server: how the request was '
                                     'sent (section 6.14).', **ref('route')}}}})
WATCHED_REQUEST = {
    'type': 'object',
    'required': ['approvalId', 'approvalCode', 'expires', 'identity', 'refs'],
    'properties': {'approvalId': STR, 'approvalCode': STR, 'since': STR,
                   'expires': STR, 'identity': ref('identity'),
                   'refs': {'type': 'array', 'items': ref('reference')},
                   'pinned': {'description': '[D] A server group member\'s request: the '
                              'pinned state of each file of the program, by path, written '
                              'as the group grant\'s pin by an answer for every member '
                              '(section 6.31).', 'type': 'object',
                              'additionalProperties': {'type': 'string', 'pattern': r'^[0-9a-f]{64}( folder:[0-9a-f]{64})?$'}}}}
message('approvals.watch', 'admin', 'a2s', 'A',
        'List the requests a paired host published for its approvers (7.5).',
        ['id', 'host'], id=ref('id'), host=STR)
message('watchedApprovals', 'admin', 's2a', 'A', 'The answer to approvals.watch.',
        ['id', 'host', 'requests'], id=ref('id'), host=STR, published=STR,
        requests={'type': 'array', 'items': WATCHED_REQUEST})
message('approvals.watch.answer', 'admin', 'a2s', 'A',
        'Answer a request a paired host published (7.5).',
        ['id', 'host', 'approvalId', 'decision'], id=ref('id'), host=STR,
        approvalId=STR,
        decision={'enum': ['once', 'always', 'confirm', 'folder', 'never']},
        secret={'enum': ['ref', 'store', 'all']}, folder=STR, pin=ref('pin'),
        unit={'description': 'A lasting grant holds only in the systemd unit the program '
              'runs in (section 7.3).', **BOOL},
        image={'description': '[D] For a client in a pod: a lasting grant holds only for '
               'the image digest it runs (default true; section 7.3).', **BOOL},
        program={'description': '[D] For a client in a pod: a lasting grant holds only for '
                 'the program measured (default false; section 7.3).', **BOOL},
        imageSigner={'description': '[D] For a client in a pod whose image the node service '
                     'found signed (podSigner): a lasting grant holds for any image that '
                     'Sigstore signer signs, not one digest (section 6.31).', **BOOL},
        forGroup={'description': '[D] A lasting grant holds for every member of the '
                  'host\'s server group (section 6.28), written into the group key file; '
                  'pinned by the program\'s hash.', **BOOL})
message('keys', 'admin', 'a2s', 'A', 'List every key with its due date.', ['id'], id=ref('id'))
message('keyList', 'admin', 's2a', 'A', 'The answer to keys.', ['id', 'keys'], id=ref('id'),
        keys={'type': 'array', 'items': {
            'type': 'object',
            'required': ['kind', 'key', 'expiresAt', 'daysLeft', 'reminding'],
            'properties': {**EXPIRING_KEY['properties'], 'reminding': BOOL,
                           'own': BOOL}}})
message('keys.rotate', 'admin', 'a2s', 'A',
        'Rotate this device\'s own key pairs (the manager app only).',
        ['id'], id=ref('id'), approver=BOOL, link=BOOL, identity=BOOL)
message('keysRotated', 'admin', 's2a', 'A', 'The answer to keys.rotate.',
        ['id', 'resigned', 'delivered', 'pending'], id=ref('id'), approverKeyId=STR,
        resigned=INT0, delivered={'type': 'array', 'items': STR},
        pending={'type': 'array', 'items': STR},
        identity={'description': 'The service\'s new identity key (section 6.1).',
                  'type': 'object', 'required': ['key', 'fingerprint', 'words'],
                  'properties': {'key': ref('base64'), 'fingerprint': STR, 'words': STR}})
message('compact', 'admin', 'a2s', 'A', 'Cut the history of a vault repository now.',
        ['id', 'repository'], id=ref('id'),
        repository={'type': 'string', 'pattern': '^[^/\\s]+/[^/\\s]+$'},
        retentionDays={'description': 'Replaces the repository\'s retention: 0 after a key '
                       'change (section 6.4).', **INT0})
message('compacted', 'admin', 's2a', 'A', 'The answer to compact.',
        ['id', 'repository', 'compacted', 'oldHead', 'newHead', 'kept'], id=ref('id'),
        repository=STR, compacted=BOOL, oldHead=STR, newHead=STR, kept=INT0)
message('history.resolve', 'admin', 'a2s', 'A',
        'Answer a rewritten branch or a rolled-back store: from the manager app, '
        'or from another admin (tsm) with the master password (section 6.3).',
        ['id', 'store', 'take'], id=ref('id'), store=ref('storeName'),
        take={'enum': ['remote', 'merge']},
        password={'description': 'The master password, from an admin other than the '
                  'app that did not claim the service (section 6.3).', **SEALED})
message('token.set', 'admin', 'a2s', 'A',
        'Renew the GitHub token of a vault repository (the manager app only).',
        ['id', 'repository', 'token'], id=ref('id'),
        repository={'type': 'string', 'pattern': '^[^/\\s]+/[^/\\s]+$'}, token=STR,
        control={'description': '[C] A control repository that holds no vault (section '
                 '6.14): the token is kept in the primary for every approver.', **BOOL})
message('derive.test', 'admin', 'a2s', 'B',
        'Test a derivation source: make a credential now, answer its kind and expiry (the '
        'manager app only).',
        ['id', 'store', 'uuid'], id=ref('id'), store=ref('storeName'), uuid=STR)
message('tokenSet', 'admin', 's2a', 'A', 'The answer to token.set.',
        ['id', 'repository', 'where'], id=ref('id'), repository=STR,
        where={'enum': ['keychain', 'primary']}, expiresAt=STR)
message('github.app', 'admin', 'a2s', 'B', 'The device\'s GitHub App sign-in.', ['id'],
        id=ref('id'))
message('githubApp', 'admin', 's2a', 'B', 'The answer to github.app; never a token.',
        ['id', 'state'], id=ref('id'), state=GITHUB_APP_STATE, clientId=STR,
        signedInClientId=STR, login=STR, accessExpiresAt=ref('timestamp'),
        refreshExpiresAt=ref('timestamp'), userCode=STR, verificationUri=STR)
message('github.app.configure', 'admin', 'a2s', 'B',
        'Name the user\'s GitHub App in the primary (the manager app only).',
        ['id', 'clientId'], id=ref('id'),
        clientId={'description': 'The App\'s client id; "" removes it.', **STR})
message('github.signIn', 'admin', 'a2s', 'B', 'Start the GitHub App\'s device flow.',
        ['id'], id=ref('id'), clientId=STR)
message('deviceCode', 'admin', 's2a', 'B', 'The answer to github.signIn.',
        ['id', 'userCode', 'verificationUri', 'expiresIn', 'interval'], id=ref('id'),
        userCode=STR, verificationUri=STR, expiresIn=INT0, interval=INT0)
message('github.signOut', 'admin', 'a2s', 'B', 'Drop the device\'s GitHub App tokens.',
        ['id'], id=ref('id'))
message('github.repository.targets', 'admin', 'a2s', 'D',
        'The accounts the GitHub App is installed on, for the signed-in user (the manager '
        'app only, section 6.14).', ['id'], id=ref('id'))
message('githubRepositoryTargets', 'admin', 's2a', 'D',
        'The answer to github.repository.targets; never a token.', ['id', 'targets'],
        id=ref('id'),
        targets={'type': 'array', 'items': {
            'type': 'object', 'required': ['owner', 'kind', 'canCreate', 'allRepositories'],
            'properties': {
                'owner': STR, 'kind': {'enum': ['user', 'organization']},
                'canCreate': {'description': 'The installation has Administration: write.',
                              **BOOL},
                'allRepositories': {'description': 'It covers every repository of the '
                                    'account (else selected ones).', **BOOL},
                'settingsUrl': {'description': 'The installation\'s settings page.', **STR},
                'appSlug': STR}}})
message('github.repository.create', 'admin', 'a2s', 'D',
        'Create a private control repository through the GitHub App sign-in (the manager '
        'app only, section 6.14).', ['id', 'name'], id=ref('id'),
        owner={'description': 'The account; default the signed-in user.',
               'type': 'string', 'pattern': '^[A-Za-z0-9-]{1,39}$'},
        name={'description': 'The repository\'s name.', 'type': 'string',
              'pattern': '^[A-Za-z0-9._-]{1,100}$'})
message('githubRepository', 'admin', 's2a', 'D', 'The answer to github.repository.create.',
        ['id', 'repository'], id=ref('id'),
        repository={'description': 'owner/name of the repository created.', **STR})
message('settings.get', 'admin', 'a2s', 'A', 'Read the device settings; on the link, the '
        'host\'s, by an approver it trusts (section 9.7).', ['id'], also=['link'],
        id=ref('id'))
message('deviceSettings', 'admin', 's2a', 'A', 'The answer to settings.get and '
        'link.settings.get.',
        ['id', 'device', 'cliApprovals', 'stores'], also=['link'], id=ref('id'),
        device={'description': 'The device settings (section 6.3), each member when set.',
                'type': 'object'},
        cliApprovals=BOOL,
        stores={'type': 'array', 'items': ref('storeName')},
        development={'description': 'Phase C: the open vaults of kind development, for the '
                     'unusual-use alerts an approver computes (section 7.8).',
                     'type': 'array', 'items': ref('storeName')},
        host={'description': 'The paired host whose settings these are (link.settings.get).',
              **STR})
message('settings.set', 'admin', 'a2s', 'A', 'Write the device settings: from the manager '
        'app, from another admin (tsm) with the master password, or on the link from an '
        'approver the host trusts (section 9.7).',
        ['id', 'device'], also=['link'], id=ref('id'),
        device={'description': 'The whole device settings (section 6.3).', 'type': 'object'},
        password={'description': 'The master password, from an admin other than the app '
                  'that did not claim the service (section 6.3).', **SEALED})
message('link.settings.get', 'admin', 'a2s', 'C', 'Read a paired host\'s device settings over '
        'its approval link (the manager app only).', ['id', 'host'], id=ref('id'), host=STR)
message('link.settings.set', 'admin', 'a2s', 'C', 'Write a paired host\'s device settings '
        'over its approval link (the manager app only).', ['id', 'host', 'device'],
        id=ref('id'), host=STR,
        device={'description': 'The whole device settings (section 6.3).', 'type': 'object'})
message('remote.pair', 'admin', 'a2s', 'C', 'Open a remote admin pairing window '
        '(section 6.9).', ['id'], id=ref('id'))
message('remotePairing', 'admin', 's2a', 'C', 'The answer to remote.pair.',
        ['id', 'code', 'address', 'expires', 'identity'], id=ref('id'),
        code={'description': 'The pairing code (section 9.8).',
              'type': 'string', 'pattern': r'^[0-9]{1,3}-[a-z]+-[a-z]+$'},
        address={'description': 'Where the listener is bound (address:port).', **STR},
        expires=ref('timestamp'),
        identity={'description': 'The service\'s identity words (section 6.1).', **STR})
message('remote.list', 'admin', 'a2s', 'C', 'The devices paired for remote admin '
        '(section 6.9).', ['id'], id=ref('id'))
message('remoteDevices', 'admin', 's2a', 'C', 'The answer to remote.list.',
        ['id', 'devices', 'paired'], id=ref('id'), listen=STR, address=STR, devices=INT0,
        paired={'type': 'array', 'items': {
            'type': 'object', 'required': ['device', 'pairedAt'],
            'properties': {'device': STR, 'pairedAt': ref('timestamp'),
                           'lastUsed': ref('timestamp')}}})
message('remote.revoke', 'admin', 'a2s', 'C', 'Forget a remote admin device and end its '
        'sessions (section 6.9).', ['id', 'device'], id=ref('id'), device=STR)
message('audit.query', 'admin', 'a2s', 'A', 'Read the audit log.', ['id', 'from', 'to'],
        id=ref('id'), **{'from': ref('timestamp')}, to=ref('timestamp'), subject=STR,
        ref=ref('reference'))
message('auditRecords', 'admin', 's2a', 'A', 'The answer to audit.query.', ['id', 'records'],
        id=ref('id'),
        records={'type': 'array', 'items': {
            'type': 'object', 'required': ['time', 'host', 'identity', 'refs', 'outcome'],
            'properties': {'time': ref('timestamp'), 'host': STR, 'identity': ref('identity'),
                           'refs': {'type': 'array', 'items': ref('reference')},
                           'outcome': {'description': '"allowed", "denied:<reason>", an error '
                                       'kind, or for a lookup "matched" / "proposed".',
                                       **STR},
                           'grantId': STR, 'approver': STR,
                           'entries': {'type': 'array', 'items': STR},
                           'ssh': SSH_USE,
                           'derived': {'type': 'object'},
                           'purpose': {'description': '[D] The purpose the request named '
                                       '(section 5.2).', **STR},
                           'fingerprint': {'description': '[D] A fingerprint request\'s '
                                           '{context, compare?} (section 5.12).',
                                           'type': 'object'},
                           'seq': {'description': 'audit.host.query: the entry\'s number '
                                   'in the host\'s chain (section 7.7).', **INT0}}}},
        host=STR)
AUDIT_HOST = {'type': 'object', 'required': ['host', 'since', 'seq', 'hash', 'signedSeq'],
              'properties': {'host': STR, 'since': ref('timestamp'), 'baseSeq': INT0,
                             'seq': INT0, 'hash': STR, 'signedSeq': INT0,
                             'signedTime': ref('timestamp'), 'received': ref('timestamp'),
                             'unsignedSince': ref('timestamp'), 'brokenSeq': INT0,
                             'brokenReason': {'enum': ['gap', 'reordered', 'changed',
                                                       'bad_head']},
                             'alert': {'type': 'object', 'required': ['kind', 'message'],
                                       'properties': {
                                           'kind': {'enum': ['lag', 'broken', 'unsigned']},
                                           'message': STR}},
                             'hardening': {'description': 'The server\'s hardening warnings '
                                           'at its last unlock (section 6.11).',
                                           'type': 'array', 'items': STR},
                             'replacedBy': {'description': '[D] A server group member '
                                            'replaced as cattle: the member a policy '
                                            'admitted after its audit last came (no lag '
                                            'alert then; section 6.28).', **STR},
                             'replaces': {'description': '[D] The member this one '
                                          'replaced (section 6.28).', **STR}}}
message('audit.hosts', 'admin', 'a2s', 'C', 'The audit chains this device holds of the '
        'hosts it approves for (section 7.7).', ['id'], id=ref('id'))
message('auditHosts', 'admin', 's2a', 'C', 'The answer to audit.hosts.', ['id', 'hosts'],
        id=ref('id'), hosts={'type': 'array', 'items': AUDIT_HOST})
STORE_AUDIT = {
    'type': 'object', 'required': ['audit', 'records', 'connected', 'admin'],
    'properties': {
        'audit': {'description': 'The realm\'s audit id: <address>/<client>/<realm>.',
                  **STR},
        'address': STR, 'server': ref('fingerprint'), 'client': ref('storeId'),
        'serverRealm': ref('storeId'), 'records': INT0, 'received': ref('timestamp'),
        'problem': {'enum': ['gap', 'reordered', 'changed', 'bad_head']},
        'connected': BOOL, 'admin': BOOL}}
message('audit.stores', 'admin', 'a2s', 'D', 'The tsm server realms whose audit this client '
        'admin\'s device keeps (section 6.17).', ['id'], id=ref('id'))
message('auditStores', 'admin', 's2a', 'D', 'The answer to audit.stores.', ['id', 'stores'],
        id=ref('id'), stores={'type': 'array', 'items': STORE_AUDIT})
message('audit.store.query', 'admin', 'a2s', 'D', 'Read a tsm server realm\'s audit records '
        'this device keeps (section 6.17); answered with auditStore.', ['id', 'audit'],
        id=ref('id'), audit=STR, **{'from': INT0},
        limit={'type': 'integer', 'minimum': 1, 'maximum': 5000})
message('auditStore', 'admin', 's2a', 'D', 'The answer to audit.store.query: the records '
        'after from, oldest first.', ['id', 'audit', 'records'], id=ref('id'), audit=STR,
        records={'type': 'array', 'items': ref('storeAuditRecord')})
message('audit.host.query', 'admin', 'a2s', 'C', 'Read a host\'s audit records this device '
        'holds (section 7.7); answered with auditRecords.', ['id', 'host', 'from', 'to'],
        id=ref('id'), host=STR, **{'from': ref('timestamp')}, to=ref('timestamp'),
        subject=STR, ref=STR, outcome=STR)
message('audit.verify', 'admin', 'a2s', 'C', 'Walk a host\'s held audit chain again '
        '(section 7.7).', ['id', 'host'], id=ref('id'), host=STR)
message('auditVerified', 'admin', 's2a', 'C', 'The answer to audit.verify.',
        ['id', 'host', 'ok', 'baseSeq', 'seq', 'signedSeq'], id=ref('id'), host=STR,
        ok=BOOL, baseSeq=INT0, seq=INT0, signedSeq=INT0, signedTime=ref('timestamp'),
        brokenSeq=INT0, brokenReason={'enum': ['gap', 'reordered', 'changed', 'bad_head']})
message('hosts.state', 'admin', 'a2s', 'C', 'The key file and store states the hosts this '
        'device approves for last sent over the approval link (section 9.7).', ['id'],
        id=ref('id'))
message('hostsState', 'admin', 's2a', 'C', 'The answer to hosts.state.', ['id', 'hosts'],
        id=ref('id'), hosts={'type': 'array', 'items': HOST_STATE})
# events, pushed after subscribe (section 6.5)
message('unlock_needed', 'admin', 's2a', 'A', 'A client waits for an unlock.', [],
        identity=ref('identity'))
message('approval_needed', 'admin', 's2a', 'A', 'A request needs an approval.',
        ['approvalId', 'host', 'identity', 'refs', 'resolved'], also=['link'], approvalId=STR, host=STR,
        identity=ref('identity'), refs={'type': 'array', 'items': ref('reference')},
        resolved={'type': 'array', 'items': {
            'type': 'object', 'required': ['store', 'path', 'kind'],
            'properties': {'store': ref('storeName'), 'path': STR, 'kind': STR}}},
        hostHint=STR, approvalCode={'type': 'string', 'pattern': '^[A-Z2-7]{10}$'},
        wantClientToken=BOOL, ssh=SSH_USE,
        purpose={'description': '[D] The purpose the request named (section 5.2), shown '
                 'with it; never a reason to answer it.', **STR},
        fingerprint={'description': '[D] A fingerprint request (section 5.12), which answers '
                     'no value.', 'type': 'object', 'required': ['context'],
                     'properties': {'context': STR, 'compare': BOOL}},
        development={'description': 'The checks relaxed for a request of development '
                     'secrets only (section 7.3).',
                     'type': 'array', 'items': {'enum': [
                         'injection-variables', 'folder-pin', 'pins', 'tsm-run-command',
                         'prompts', 'folder-decision']}},
        profile=dict(SECURITY_PROFILE, description='The asking device\'s security profile '
                     '(section 6.12).'),
        signer={'description': '[D] The program\'s signer, when it is signed: a lasting '
                'answer with pin signer holds for any build it signs (section 7.3).',
                'type': 'object', 'required': ['kind', 'value', 'label'],
                'properties': {'kind': {'enum': ['macos-dr', 'authenticode', 'sigstore']},
                               'value': STR, 'label': STR}},
        podSigner={'description': '[D] For a client in a pod: the verified Sigstore signer '
                   'of its image, <identity>|<issuer> (section 6.31).', **STR},
        pinned={'description': '[D] A server group member\'s request: the pinned state of '
                'each file of the program as measured, by path, which an approver writes as '
                'the group grant\'s pin (section 6.31).',
                'type': 'object', 'additionalProperties': {
                    'type': 'string',
                    'pattern': r'^[0-9a-f]{64}( folder:[0-9a-f]{64})?$'}},
        confirmOnly={'description': '[B] A confirmation of one ssh-agent signature a grant '
                     'allows: answered once or never, nothing written (section 7.6).', **BOOL},
        pick={'description': '[B] A helper\'s pick prompt: the logins to pick from '
              '(section 5.5).',
              'type': 'array', 'items': {
                  'type': 'object', 'required': ['entryId', 'title', 'userName', 'matchedUrl'],
                  'properties': {'entryId': STR, 'title': STR, 'userName': STR,
                                 'matchedUrl': STR}}},
        url={'description': '[B] The page or host the logins of a pick or browser prompt '
             'match.', **STR},
        browser={'description': '[B] A browser prompt: the browser host asks for the logins of '
                 'the page `url`; a lasting answer names the browser (`exe-from`, '
                 'section 5.5).', **BOOL},
        passkey={'description': '[C] A browser prompt of passkeys (section 5.8).', **BOOL},
        passkeyCreate={'description': '[C] A new passkey to confirm (section 5.8).',
                       'type': 'object', 'required': ['rpId', 'userName', 'url', 'vaults'],
                       'properties': {'rpId': STR, 'userName': STR, 'url': STR,
                                      'vaults': {'description': 'The vaults that may take '
                                                 'the passkey, in the app\'s order.',
                                                 'type': 'array', 'items': STR},
                                      'home': {'description': 'The vault holding a passkey '
                                               'or login of the site, which takes it; absent '
                                               'when none does and the approver picks one of '
                                               'vaults (store of approve).', **STR}}},
        generate={'description': '[D] An entry a program generates, to confirm (section '
                  '5.10).', 'type': 'object',
                  'required': ['ref', 'store', 'path', 'kind', 'purpose', 'replace'],
                  'properties': {'ref': ref('reference'), 'store': ref('storeName'),
                                 'path': STR, 'kind': {'enum': GENERATION_KINDS},
                                 'purpose': STR, 'replace': BOOL,
                                 'dimensions': {'type': 'object',
                                                'additionalProperties': STR}}})
message('approval_closed', 'admin', 's2a', 'A', 'A prompt was answered or ended elsewhere.',
        ['approvalId', 'outcome'], also=['link'], approvalId=STR,
        outcome={'enum': ['approved', 'denied', 'timeout', 'abandoned', 'no_approver',
                          'unreachable']})
message('devicechange_needed', 'admin', 's2a', 'C',
        'A paired host asks this device to approve a device change (section 9.4).',
        ['approvalId', 'host', 'change'], also=['link'], approvalId=STR, host=STR,
        change=DEVICE_CHANGE)
message('devicechange_closed', 'admin', 's2a', 'C', 'A device change was answered or ended.',
        ['approvalId', 'outcome'], also=['link'], approvalId=STR, host=STR,
        outcome={'enum': ['approved', 'refused', 'cancelled']})
message('device_change', 'admin', 's2a', 'C',
        'A device change this device prepared waits, was carried out, refused or failed.',
        ['changeId', 'action', 'device', 'state'], changeId=STR,
        action={'enum': ['revoke', 'slot', 'forget']}, device=STR,
        state={'enum': ['pending', 'done', 'refused', 'failed']},
        approvers={'type': 'array', 'items': STR}, approver=STR,
        rewritten={'type': 'array', 'items': ref('storeName')}, reason=STR,
        storeLists={'description': '[D] A revocation on a server realm: the device lists '
                    'it was taken out of (section 9.8).', **INT0})
message('device_compromised', 'admin', 's2a', 'C',
        'A compromise declared here was carried out once its revocation was approved.',
        ['device', 'report'], device=STR, report=COMPROMISE_REPORT,
        markdown={'description': 'The report as Markdown.', **STR})
message('github_sign_in', 'admin', 's2a', 'B', 'A GitHub App device flow ended, or a sign-out.',
        ['outcome'], outcome={'enum': ['signed_in', 'denied', 'expired', 'device_flow_disabled',
                                       'bad_client_id', 'failed', 'signed_out']}, login=STR)
message('locked', 'admin', 's2a', 'A', 'The service locked.')
message('unlocked', 'admin', 's2a', 'A', 'The service unlocked.')
message('store_changed', 'admin', 's2a', 'A', 'A store was reopened with new content.',
        ['store'], store=ref('storeName'), revision=STR)
message('store_state', 'admin', 's2a', 'A', 'A store changed state.',
        ['store', 'state', 'source', 'notPushed'], store=ref('storeName'),
        state=ref('storeState'), source=ref('source'), fetchedAt=ref('timestamp'),
        backend=ref('backend'),
        notPushed=INT0, rewritten=REWRITTEN, keyChanged=KEY_CHANGED, reason=WAIT_REASON,
        rollback=ROLLBACK)
message('key_expiry', 'admin', 's2a', 'A', 'A key the product rotates expires soon.',
        ['key', 'expiresAt', 'daysLeft'], key=STR, expiresAt=ref('timestamp'),
        daysLeft={'type': 'integer'})
message('rate_limited', 'admin', 's2a', 'A', 'An identity is held back.',
        ['identity', 'until'], identity=ref('identity'), until=ref('timestamp'))
message('proposal', 'admin', 's2a', 'B', 'A login the browser host or a helper proposed.',
        ['password'], url=STR,
        fileKey={'description': '[D] A file\'s password (section 5.7): title names the file.',
                 **ref('fileKey')},
        title=STR, userName=STR, password=STR,
        toModify={'description': '[D] With fileKey: the password to modify the file.', **BOOL})
ALTERNATIVES['proposal'] = [['url', 'userName'], ['fileKey', 'title']]
message('security_profile', 'admin', 's2a', 'C',
        'A device\'s security profile was set (section 6.12).',
        ['device', 'profile'], device=STR, profile=SECURITY_PROFILE)
message('host_state', 'admin', 's2a', 'C',
        'A host this device approves for sent a new key file or store state over the '
        'approval link (section 9.7); hosts.state reads it.',
        ['host'], host=STR)
message('audit_alert', 'admin', 's2a', 'C',
        'A host\'s shipped audit raised an alert, or the alert ended (section 7.7).',
        ['host', 'kind'], host=STR,
        kind={'description': 'broken, unsigned or lag; null when the alert ended.',
              'enum': ['broken', 'unsigned', 'lag', None]},
        message=STR)

# ---- the approval link (section 9.7) -------------------------------------
message('ready', 'link', 'a2h', 'A', 'The approver\'s first transport frame; confirms the '
        'handshake.')
message('rekey', 'link', 'both', 'A', 'The sender renews its sending key after this frame.')
message('grant', 'link', 'a2h', 'A', 'A signed grant for the host to apply at once; with '
        'approvalId it answers that waiting request, with clientToken it brings the token of '
        'its exe-token subject (section 7.4).',
        ['id', 'grant'], id=ref('id'), grant=ref('grant'), clientToken=ref('base64'),
        approvalId=STR)
message('revoke', 'link', 'a2h', 'A', 'A signed revocation for the host to apply at once.',
        ['id', 'host', 'grantId', 'revoked', 'approver', 'signatures'], id=ref('id'), host=STR,
        grantId=STR, revoked=ref('timestamp'), approver=STR, signatures=ref('signatures'))
message('keychange', 'link', 'a2h', 'A', 'A key-change statement of the approver key.',
        ['id', 'statement'], id=ref('id'), statement=ref('keyChange'))
message('devicechange.answer', 'link', 'a2h', 'C',
        'An approver\'s answer to a device change: refused, or approved and signed.',
        ['id', 'approvalId', 'decision'], id=ref('id'), approvalId=STR,
        decision={'enum': ['approve', 'never']}, change=DEVICE_CHANGE)
message('linkKey', 'link', 'both', 'A', 'The sender\'s new approval-link public key.',
        ['id', 'device', 'x25519', 'mlKem768'], id=ref('id'), device=STR,
        x25519=ref('base64_32'),
        mlKem768={'description': '1,184 bytes, standard base64.', **ref('base64')})
message('ping', 'link', 'h2a', 'D',
        'The host checks that the approver still answers (section 9.7, the keepalive): sent '
        'every 30 seconds; the approver answers pong.')
message('pong', 'link', 'a2h', 'D',
        'The approver\'s answer to the host\'s ping (section 9.7, the keepalive).')
message('held', 'link', 'h2a', 'C',
        'A server\'s own lasting answer (an approval code answered there), for the approver '
        'to write into its key file (section 6.11).',
        ['grant'], grant=ref('grant'))
message('renew', 'link', 'h2a', 'C',
        'Grants a server used that end soon, for the approver to renew in its key file '
        '(section 6.11).',
        ['grantIds'], grantIds={'type': 'array', 'items': STR})
CVM_CERTIFICATES = {'description': 'SEV-SNP: the certificates by kind (vcek, vlek, ask, '
                    'ark), DER in base64.', 'type': 'object', 'additionalProperties': STR}
CVM_AZURE = {'description': 'azure-snp and azure-tdx: the vTPM quote (TPMS_ATTEST) its '
             'attestation key signed with the binding\'s SHA-256 as qualifying data, its '
             'signature, the PCR values it covers (32 bytes each, in its order), and on TDX '
             'the quote of the HCL report\'s TD report; base64.',
             'type': 'object', 'required': ['tpmQuote', 'tpmSignature', 'pcrs'],
             'properties': {'tpmQuote': STR, 'tpmSignature': STR, 'pcrs': STR,
                            'tdxQuote': STR}}
message('release_needed', 'link', 'h2a', 'D',
        'A confidential server waits for its slot key (section 6.11): its evidence (a SEV-SNP '
        'report with the certificates its host handed over, or a TDX quote; under Azure\'s '
        'paravisor the vTPM\'s HCL report with the vTPM quote) binding this '
        'session\'s handshake hash, its one-time age recipient and its service version.',
        ['host', 'platform', 'evidence', 'recipient', 'version'], host=STR,
        platform=CVM_PLATFORM, evidence=STR,
        certificates=CVM_CERTIFICATES, azure=CVM_AZURE,
        recipient={'description': 'A hybrid age recipient (age1pq1...).', **STR},
        version=STR)
message('release_key', 'link', 'a2h', 'D',
        'The slot key released (section 6.11): an age file to the guest\'s one-time '
        'recipient, and the expected state its evidence matched.',
        ['sealed'], sealed=STR, state=CVM_STATE)
message('release_refused', 'link', 'a2h', 'D',
        'Nothing released (section 6.11), and why.', ['reason', 'message'],
        reason={'enum': ['format', 'signature', 'chain', 'debug', 'tcb', 'chip', 'binding',
                         'measurement', 'version', 'host_data', 'platform',
                         'expectation', 'revoked', 'collateral', 'challenge']},
        message=STR)
message('confidential.escrow', 'link', 'a2h', 'D',
        'Asks the server for its slot key, for the escrow in its key file (section 6.11); '
        'answered ok {slotSecret} once it checked that its machine gives platform '
        'evidence, else error unsupported.', ['id', 'platform'], id=ref('id'),
        platform=CVM_PLATFORM)
message('confidential.restore', 'link', 'a2h', 'D',
        'Gives the server its escrowed slot key back (section 6.11): it keeps it at rest '
        'again. Answered ok.', ['id', 'slotSecret'], id=ref('id'),
        slotSecret={'description': 'The slot secret, 32 bytes in base64.', **STR})
message('hostState', 'link', 'h2a', 'C',
        'The host\'s key file state (server mode) and its stores\' states, as its status '
        'reports them (sections 6.3, 6.11): when an approver connects and whenever they '
        'change.',
        ['host', 'stores'], host=STR, hostKeys=HOST_KEYS_STATE,
        control=dict(ref('controlState'), description='Server mode: where it reads its '
                     'control files (section 6.14); an approver deletes a move\'s old files '
                     'once it names the new place.'),
        stores={'type': 'array', 'items': STORE_STATUS})
message('auditHave', 'link', 'a2h', 'C',
        'The last audit entry of the host the approver holds (section 7.7): an '
        'acknowledgement, and where the host goes on.',
        ['seq'], seq=INT0)
message('audit', 'link', 'h2a', 'C',
        'Audit entries of the host after the approver\'s auditHave, with the signed heads '
        'covering them (section 7.7).',
        ['host', 'entries', 'heads'], host=STR,
        entries={'type': 'array', 'items': {
            'type': 'object', 'required': ['seq', 'prev', 'record'],
            'properties': {'seq': {'type': 'integer', 'minimum': 1},
                           'prev': {'description': 'SHA-256 of the canonical entry before, '
                                    'hex.', 'type': 'string', 'pattern': '^[0-9a-f]{64}$'},
                           'record': {'description': 'The audit record (section 7.7).',
                                      'type': 'object'}}}},
        heads={'type': 'array', 'items': {
            'description': 'A chain head tsm-audithead-v1, signed with the host\'s approver '
                           'key (sections 7.7, 9.4).',
            'type': 'object', 'required': ['host', 'seq', 'hash', 'time', 'signatures'],
            'properties': {'host': STR,
                           'seq': {'type': 'string', 'pattern': '^(0|[1-9][0-9]*)$'},
                           'hash': {'type': 'string', 'pattern': '^[0-9a-f]{64}$'},
                           'time': ref('timestamp'), 'signatures': ref('signatures')}}})


# ---- phase D: realms on a device (section 6.15) --------------------------
REALM_NAME = {'description': 'A realm\'s local name on the device (section 4.8).',
              'type': 'string', 'pattern': r'^[a-z][a-z0-9_-]*$', 'maxLength': 64}
COMMON['realmName'] = REALM_NAME
COMMON['realmInfo'] = {
    'type': 'object', 'required': ['name', 'kind', 'locator', 'default', 'locked'],
    'properties': {'name': {'$ref': '#/$defs/realmName'},
                   'uid': {'type': 'string', 'pattern': r'^[a-z2-7]{26}$'},
                   'kind': {'enum': ['github', 'file', 'tsm']}, 'locator': STR,
                   'server': STR, 'client': STR, 'realmId': STR,
                   'default': BOOL, 'locked': BOOL, 'primary': STR,
                   'serverMode': BOOL}}
FINGERPRINT = {'description': 'A server identity key\'s fingerprint (section 6.1).',
               'type': 'string', 'pattern': r'^[0-9a-f]{64}$'}
BLOB = {'description': 'A blob\'s SHA-256, lower-case hex (section 6.17).',
        'type': 'string', 'pattern': r'^[0-9a-f]{64}$'}
COMMON['fingerprint'] = FINGERPRINT
COMMON['blob'] = BLOB
COMMON['storeId'] = {'description': 'A client or realm id on a tsm server (section 6.16).',
                     'type': 'string', 'pattern': r'^[a-z0-9][a-z0-9-]{2,31}$'}
COMMON['vaultPath'] = {'description': 'A vault\'s path in a server realm (section 6.16).',
                       'type': 'string', 'maxLength': 255,
                       'pattern': r'^(?!.*(?:^|/)\.\.?(?:/|$))[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$'}
COMMON['decimal'] = {'description': 'A non-negative integer as decimal text.',
                     'type': 'string', 'pattern': '^(0|[1-9][0-9]*)$'}
COMMON['compositeSignature'] = {
    'description': 'A composite ML-DSA-65 with Ed25519 signature (RFC 10073), base64.',
    '$ref': '#/$defs/base64'}
COMMON['signedHead'] = {
    'description': 'tsm-store-head-v1 (sections 6.21, 9.4), signed by a device\'s approver key.',
    'type': 'object',
    'required': ['server', 'client', 'realm', 'vault', 'version', 'blob', 'device', 'time',
                 'signatures'],
    'properties': {'server': {'$ref': '#/$defs/fingerprint'},
                   'client': {'$ref': '#/$defs/storeId'},
                   'realm': {'$ref': '#/$defs/storeId'},
                   'vault': {'$ref': '#/$defs/vaultPath'},
                   'version': {'$ref': '#/$defs/decimal'}, 'blob': {'$ref': '#/$defs/blob'},
                   'device': STR, 'time': {'$ref': '#/$defs/timestamp'},
                   'signatures': {'$ref': '#/$defs/signatures'}}}
COMMON['treeHead'] = {
    'description': 'tsm-store-sth-v1: the head log\'s signed tree head (section 6.21).',
    'type': 'object', 'required': ['server', 'client', 'realm', 'size', 'root', 'time',
                                   'signature'],
    'properties': {'server': {'$ref': '#/$defs/fingerprint'},
                   'client': {'$ref': '#/$defs/storeId'},
                   'realm': {'$ref': '#/$defs/storeId'},
                   'size': {'type': 'integer', 'minimum': 0},
                   'root': {'type': 'string', 'pattern': r'^[0-9a-f]{64}$'},
                   'time': {'$ref': '#/$defs/timestamp'},
                   'signature': {'$ref': '#/$defs/compositeSignature'}}}
COMMON['storeAuditRecord'] = {
    'description': 'A record of a realm\'s audit (section 6.17): what a device asked of the '
                   'store, never a blob; hash the SHA-256 of its canonical JSON without hash.',
    'type': 'object', 'required': ['seq', 'prev', 'at', 'event', 'hash'],
    'properties': {
        'seq': {'type': 'integer', 'minimum': 1},
        'prev': {'type': 'string', 'pattern': r'^[0-9a-f]{64}$'},
        'hash': {'type': 'string', 'pattern': r'^[0-9a-f]{64}$'},
        'at': {'$ref': '#/$defs/timestamp'},
        'event': {'enum': ['head', 'fetched', 'written', 'deleted', 'devices_set',
                           'admins_set', 'refused', 'outside_write']},
        'device': STR, 'keyId': STR, 'vault': {'$ref': '#/$defs/vaultPath'},
        'version': {'$ref': '#/$defs/decimal'}, 'size': {'type': 'integer', 'minimum': 0},
        'address': STR, 'op': STR, 'reason': STR,
        'vaults': {'type': 'array', 'items': {
            'type': 'object', 'required': ['vault'],
            'properties': {'vault': {'$ref': '#/$defs/vaultPath'},
                           'version': {'anyOf': [{'$ref': '#/$defs/decimal'},
                                                 {'type': 'null'}]}}}},
        'added': {'type': 'array', 'items': STR},
        'removed': {'type': 'array', 'items': STR}}}
COMMON['storeAuditHead'] = {
    'description': 'tsm-store-audithead-v1: a realm audit\'s head signed with the server\'s '
                   'identity key (section 6.17).',
    'type': 'object', 'required': ['server', 'client', 'realm', 'seq', 'hash', 'time',
                                   'signature'],
    'properties': {'server': {'$ref': '#/$defs/fingerprint'},
                   'client': {'$ref': '#/$defs/storeId'},
                   'realm': {'$ref': '#/$defs/storeId'},
                   'seq': {'type': 'integer', 'minimum': 0},
                   'hash': {'type': 'string', 'pattern': r'^[0-9a-f]{64}$'},
                   'time': {'$ref': '#/$defs/timestamp'},
                   'signature': {'$ref': '#/$defs/compositeSignature'}}}
COMMON['storeHead'] = {
    'description': 'A vault\'s head with its write record (section 6.17); a commit the '
                   'server did not make (an outside write, section 6.20) has no version '
                   'and no write record.',
    'type': 'object', 'required': ['vault', 'blob', 'size', 'written'],
    'properties': {'vault': {'$ref': '#/$defs/vaultPath'},
                   'version': {'$ref': '#/$defs/decimal'}, 'blob': {'$ref': '#/$defs/blob'},
                   'size': {'type': 'integer', 'minimum': 0},
                   'written': {'$ref': '#/$defs/timestamp'}, 'writer': STR,
                   'previousBlob': {'type': 'string', 'pattern': r'^([0-9a-f]{64})?$'},
                   'outside': BOOL, 'signatures': {'$ref': '#/$defs/signatures'},
                   'alert': {'description': '[D] outside_write: an outside write while the '
                             'realm is server-only (section 6.20).',
                             'enum': ['outside_write']},
                   'migrated': {'description': '[D] The storage kind the head was copied '
                                'from by a migration (section 6.20).', **STR}}}
DEVICE_ENTRY = {'type': 'object', 'required': ['device', 'role', 'access'],
                'properties': {'device': STR, 'role': {'enum': ['approver', 'device', 'server']},
                               'access': {'enum': ['read', 'write']},
                               'approverKey': {'type': 'object',
                                               'properties': {'ed25519': {'$ref': '#/$defs/base64'},
                                                              'mlDsa65': {'$ref': '#/$defs/base64'}}},
                               'approverKeyId': {'type': 'string', 'pattern': r'^[0-9a-f]{32}$'},
                               'slotKey': {'$ref': '#/$defs/base64'}, 'slotKeyId': STR}}
COMMON['deviceList'] = {
    'description': 'tsm-store-devices-v1: a vault\'s device list (sections 6.17, 9.4).',
    'type': 'object',
    'required': ['server', 'client', 'realm', 'vault', 'version', 'devices', 'admin', 'issued',
                 'signatures'],
    'properties': {'server': {'$ref': '#/$defs/fingerprint'},
                   'client': {'$ref': '#/$defs/storeId'},
                   'realm': {'$ref': '#/$defs/storeId'},
                   'vault': {'$ref': '#/$defs/vaultPath'},
                   'version': {'$ref': '#/$defs/decimal'},
                   'devices': {'type': 'array', 'items': DEVICE_ENTRY},
                   'admin': STR, 'issued': {'$ref': '#/$defs/timestamp'},
                   'signatures': {'$ref': '#/$defs/signatures'}}}
COMMON['adminList'] = {
    'description': 'tsm-store-admins-v1: a client\'s admin list (sections 6.17, 9.4).',
    'type': 'object',
    'required': ['server', 'client', 'version', 'admins', 'writer', 'issued', 'signatures'],
    'properties': {'server': {'$ref': '#/$defs/fingerprint'},
                   'client': {'$ref': '#/$defs/storeId'},
                   'version': {'$ref': '#/$defs/decimal'},
                   'admins': {'type': 'array', 'minItems': 1, 'items': {
                       'type': 'object', 'required': ['device', 'approverKey', 'approverKeyId'],
                       'properties': {'device': STR,
                                      'approverKey': DEVICE_ENTRY['properties']['approverKey'],
                                      'approverKeyId': DEVICE_ENTRY['properties']['approverKeyId']}}},
                   'writer': STR, 'issued': {'$ref': '#/$defs/timestamp'},
                   'signatures': {'$ref': '#/$defs/signatures'}}}
COMMON['policy'] = {
    'description': 'A client\'s policy on a tsm server (section 6.16).', 'type': 'object',
    'required': ['maxRealms', 'storageKinds'],
    'properties': {'maxRealms': {'type': 'integer', 'minimum': 1},
                   'storageKinds': {'type': 'array', 'minItems': 1, 'uniqueItems': True,
                               'items': {'enum': ['local', 'object', 'github']}},
                   'quotaBytes': {'type': 'integer', 'minimum': 0},
                   'maxVaults': {'type': 'integer', 'minimum': 1},
                   'maxBlobBytes': {'type': 'integer', 'minimum': 1},
                   'keepVersions': {'type': 'integer', 'minimum': 1}}}
COMMON['storageKind'] = {'enum': ['local', 'object', 'github', 'path']}

message('realm.list', 'admin', 'a2s', 'D', 'The device\'s realms (section 6.15).',
        ['id'], id=ref('id'))
message('realms', 'admin', 's2a', 'D', 'The answer to realm.list.', ['id', 'realms'],
        id=ref('id'), realms={'type': 'array', 'items': ref('realmInfo')})
message('realm.add', 'admin', 'a2s', 'D',
        'Add an existing direct-access primary as a realm (section 6.15).',
        ['id', 'name', 'primary', 'password'], id=ref('id'), name=ref('realmName'),
        primary={'description': 'A github: or file: locator.', **STR},
        password={'description': 'The realm\'s master password.', **SEALED},
        keyFile={'description': 'Its key file, base64, sealed.', **SEALED},
        repositoryKey={'description': 'Its repository key, sealed.', **SEALED},
        token={'description': 'A GitHub token for its repository, sealed.', **SEALED})
message('realm.create', 'admin', 'a2s', 'D',
        'Create a new empty primary with a new realm uid and make it a realm (section 6.15): '
        'at primary, or, with server, as a new realm of the client on that tsm server '
        '(section 6.18).',
        ['id', 'name', 'password'], id=ref('id'), name=ref('realmName'),
        primary={'description': 'A github: or file: locator where it is written (without '
                 'server).', **STR},
        server={'description': '[D] The tsm server and client: the primary is a new realm there, '
                'made as the client\'s admin within its policy.',
                'type': 'object', 'required': ['address', 'client'],
                'properties': {'address': STR, 'client': ref('storeId'),
                               'serverIdentity': {'description': 'Default: the key of a realm '
                                                  'of that client this device holds.', **STR}}},
        realm={'description': '[D] With server: the server realm id.', **ref('storeId')},
        storage={'description': '[D] With server: local (default) or github.',
                 'enum': ['local', 'github']},
        repository={'description': '[D] With server and github: owner/name.', **STR},
        password={'description': 'The new master password.', **SEALED},
        kind={'description': 'The primary\'s file kind; default kdbx. tsmx is refused '
              '(unsupported): the outer encryption is added later (vault.move).',
              'enum': ['kdbx', 'tsmx']},
        token={'description': 'A GitHub token for a github: primary\'s repository, or with '
               'server and github the server realm\'s repository, sealed.',
               **SEALED})
message('realm.remove', 'admin', 'a2s', 'D',
        'Forget a realm on this device; its primary stays where it is (section 6.15).',
        ['id', 'realm', 'password'], id=ref('id'), password={**SEALED})
message('realm.pair', 'admin', 'a2s', 'D',
        'Receive a pairing into a further realm of this device (sections 6.15, 9.8).',
        ['id', 'code'], id=ref('id'),
        name={'description': 'The realm\'s local name; default the giver\'s name for it.',
              **ref('realmName')},
        code={'description': 'The pairing code, sealed.', **SEALED},
        address=STR, port={'type': 'integer', 'minimum': 1, 'maximum': 65535},
        relay={'description': 'A relay the pairing goes through (github:, tsm:, wormhole:).',
               **STR},
        relayToken={'description': 'This device\'s token for a GitHub relay, sealed.',
                    **SEALED},
        relayApi={'description': 'GitHub Enterprise\'s API for a GitHub relay.', **STR},
        password={'description': 'The realm\'s master password, sealed; none for a '
                  'server\'s bundle.', **SEALED},
        approvalLink={'description': 'Where this device\'s approval link for the realm '
                      'listens.', **STR},
        server={'description': 'Pair as a server in server mode in this realm.', **BOOL})
message('realm.leave', 'admin', 'a2s', 'D',
        'Leave a further realm: this device\'s revocation written for its approvers, the '
        'realm forgotten here (section 6.15).',
        ['id', 'realm', 'password'], id=ref('id'), realm=ref('realmName'),
        password={'description': 'The realm\'s master password, sealed.', **SEALED})
message('realm.rename', 'admin', 'a2s', 'D', 'Change a realm\'s local name (section 6.15).',
        ['id', 'realm', 'to'], id=ref('id'), to=ref('realmName'))
message('realm.default', 'admin', 'a2s', 'D', 'Make a realm the device\'s default (section 6.15).',
        ['id', 'realm'], id=ref('id'))
message('invite.server', 'admin', 'a2s', 'D',
        'The server an invitation link names, its identity key checked against the link, '
        'its words answered to compare before the code is typed; nothing redeemed '
        '(section 6.19).',
        ['id', 'link'], id=ref('id'),
        link={'description': 'The invitation link, sealed.', **SEALED},
        address={'description': 'Where the server is reached when not at its public URL '
                 '(section 6.22 R2).', **STR})
message('invite.redeem', 'admin', 'a2s', 'D',
        'Redeem a tsm server\'s invitation (section 6.19).',
        ['id', 'link', 'code', 'name', 'password'], id=ref('id'),
        link={'description': 'The invitation link, sealed.', **SEALED},
        code={'description': 'The verification code, sealed.', **SEALED},
        name=ref('realmName'),
        password={'description': 'The master password of the realm joined or created.',
                  **SEALED},
        create={'type': 'object', 'required': ['storage'],
                'properties': {'realm': ref('storeId'),
                               'storage': {'enum': ['local', 'object', 'github']},
                               'repository': STR}},
        token={'description': 'With create github: the repository\'s token, sealed.',
               **SEALED},
        address={'description': 'Where the server is reached when not at its public URL '
                 '(a VPN, section 6.22 R2): https, or http on loopback; the realm keeps '
                 'reaching it there.', **STR})
message('realms_changed', 'admin', 's2a', 'D', 'Event: a realm was added, created, removed '
        'or renamed (section 6.15).', ['realms'],
        realms={'type': 'array', 'items': ref('realmInfo')})
message('splitView.resolve', 'admin', 'a2s', 'D',
        'End the split view of a store by keeping one of its heads: the head is fetched, '
        'written over every other as a new version, and writes go on (section 6.21). '
        'Without the app: the master password, sealed.',
        ['id', 'store'], id=ref('id'),
        store={'description': 'The store whose vault is on a tsm server (for a split view '
               'of the whole realm, any of its stores).', **STR},
        keep={'description': 'The blob of the head kept: one of the split view\'s heads, '
              'or absent for this device\'s copy (the last version it verified).',
              **ref('blob')},
        password={'description': 'Not from the app: the master password, sealed.',
                  **SEALED})
message('split_view', 'admin', 's2a', 'D', 'Event: the heads a tsm server showed do not '
        'agree (section 6.21): writes to the vault (every vault of the realm for *) stop, '
        'reads go on from the last version verified.',
        ['realm', 'server', 'client', 'serverRealm', 'vault', 'reason', 'heads', 'raised',
         'resolved'], **SPLIT_VIEW)
message('store_alert', 'admin', 's2a', 'D', 'Event: a tsm server realm reports something '
        '(sections 6.17, 6.18, 6.20): a write to an adopted repository the server did not '
        'make while it is server-only, this device revoked, its audit not checking.',
        ['realm', 'kind'], **STORE_ALERT)
message('storeHeads', 'link', 'both', 'D',
        'The heads gossip of a realm over the approval link (section 6.21).',
        ['realm', 'sth', 'heads'], realm=ref('realmName'), sth=ref('treeHead'),
        heads={'type': 'array', 'maxItems': 256, 'items': ref('signedHead')})

# ---- phase D: the store API of a tsm server (section 6.17) ----------------
SCOPE = dict(client=ref('storeId'), realm=ref('storeId'))
SIGS = ref('signatures')
message('store.challenged', 'store', 's2d', 'D',
        'The answer to GET /v1/challenge: the server proves its identity key.',
        ['address', 'nonce', 'clientNonce', 'time', 'identity', 'signature'],
        address={'description': 'The address the server signs for: its public URL, '
                                'else its tunnel address, else the address the request '
                                'came to (section 6.17).', **STR},
        nonce=ref('base64_32'), clientNonce=ref('base64_32'), time=ref('timestamp'),
        identity={'description': 'The server\'s public identity key.', **ref('base64')},
        signature=ref('compositeSignature'))
message('store.auth', 'store', 'd2s', 'D', 'Open a session: tsm-store-auth-v1 signed by the '
        'device\'s approver key in the realm, or a slot key\'s id.',
        ['client', 'realm', 'device', 'nonce', 'clientNonce', 'time'], **SCOPE, device=STR,
        keyId={'type': 'string', 'pattern': r'^[0-9a-f]{32}$'}, slotKeyId=STR,
        nonce=ref('base64_32'), clientNonce=ref('base64_32'), time=ref('timestamp'),
        signatures=SIGS)
message('store.session', 'store', 's2d', 'D', 'The answer to store.auth.',
        ['expires', 'access'], token=STR,
        sealedToken={'description': 'For a slot key: an age file to its recipient.',
                     **ref('base64')},
        expires=ref('timestamp'),
        access={'type': 'object', 'properties': {
            'read': {'type': 'array', 'items': ref('vaultPath')},
            'write': {'type': 'array', 'items': ref('vaultPath')}}})
message('store.head', 'store', 'd2s', 'D', 'The current heads of a realm\'s vaults.',
        ['client', 'realm'], **SCOPE, vaults={'type': 'array', 'items': ref('vaultPath')})
message('store.heads', 'store', 's2d', 'D', 'The answer to store.head.', ['heads'],
        heads={'type': 'array', 'items': ref('storeHead')}, sth=ref('treeHead'),
        mode={'description': '[D] The realm\'s mode (section 6.20).',
              'enum': ['direct', 'serverOnly', 'migrating']},
        parallel={'description': '[D] Devices may still write the realm\'s repository '
                  'directly (parallel access, section 6.20).', 'const': True})
WRITE_FIELDS = dict(**SCOPE, vault=ref('vaultPath'), version=ref('decimal'),
                    previousBlob={'type': 'string', 'pattern': r'^([0-9a-f]{64})?$'})
message('store.write', 'store', 'd2s', 'D', 'Make an uploaded blob a vault\'s head: '
        'tsm-store-write-v1 signed by the writer.',
        ['client', 'realm', 'vault', 'version', 'previousBlob', 'blob', 'size', 'writer',
         'written', 'signatures'], **WRITE_FIELDS, blob=ref('blob'),
        size={'type': 'integer', 'minimum': 0}, writer=STR, written=ref('timestamp'),
        signatures=SIGS)
message('store.written', 'store', 's2d', 'D', 'The answer to store.write.',
        ['vault', 'version', 'blob'], vault=ref('vaultPath'), version=ref('decimal'),
        blob=ref('blob'), sth=ref('treeHead'))
message('store.delete', 'store', 'd2s', 'D', 'Remove a vault: tsm-store-delete-v1 signed by '
        'an approver of it.',
        ['client', 'realm', 'vault', 'version', 'previousBlob', 'deleter', 'deleted',
         'signatures'], **WRITE_FIELDS, deleter=STR, deleted=ref('timestamp'), signatures=SIGS)
message('store.deleted', 'store', 's2d', 'D', 'The answer to store.delete.', ['vault'],
        vault=ref('vaultPath'), sth=ref('treeHead'))
message('store.uploaded', 'store', 's2d', 'D', 'The answer to a blob\'s PUT (section 6.17).',
        ['blob'], blob=ref('blob'))
message('store.history', 'store', 'd2s', 'D', 'The kept versions of a vault.',
        ['client', 'realm', 'vault'], **SCOPE, vault=ref('vaultPath'))
message('store.versions', 'store', 's2d', 'D', 'The answer to store.history, newest first.',
        ['vault', 'versions'], vault=ref('vaultPath'),
        versions={'type': 'array', 'items': ref('storeHead')})
message('store.devices', 'store', 'd2s', 'D', 'The client\'s admin list and the realm\'s '
        'device lists.', ['client', 'realm'], **SCOPE, vault=ref('vaultPath'))
message('store.deviceLists', 'store', 's2d', 'D', 'The admin list and device lists.',
        ['admins', 'lists'], admins=ref('adminList'),
        lists={'type': 'array', 'items': ref('deviceList')})
message('store.devices.set', 'store', 'd2s', 'D', 'Set a vault\'s device list.',
        ['client', 'realm', 'list'], **SCOPE, list=ref('deviceList'))
message('store.admins.set', 'store', 'd2s', 'D', 'Set the client\'s admin list.',
        ['client', 'admins'], client=ref('storeId'), admins=ref('adminList'))
message('store.log.proof', 'store', 'd2s', 'D', 'The head log\'s consistency and inclusion '
        'proofs (section 6.21).', ['client', 'realm'], **SCOPE,
        **{'from': {'type': 'integer', 'minimum': 0}},
        to={'type': 'integer', 'minimum': 0},
        leaves={'type': 'array', 'maxItems': 256,
                'items': {'type': 'string', 'pattern': r'^[0-9a-f]{64}$'}})
message('store.log', 'store', 's2d', 'D', 'The answer to store.log.proof and '
        'store.heads.put.', ['sth', 'consistency', 'inclusion'], sth=ref('treeHead'),
        consistency={'type': 'array', 'items': {'type': 'string', 'pattern': r'^[0-9a-f]{64}$'}},
        inclusion={'type': 'array', 'items': {
            'type': 'object', 'required': ['leaf', 'index', 'path'],
            'properties': {'leaf': {'type': 'string', 'pattern': r'^[0-9a-f]{64}$'},
                           'index': {'type': 'integer', 'minimum': 0},
                           'path': {'type': 'array', 'items': {
                               'type': 'string', 'pattern': r'^[0-9a-f]{64}$'}}}}})
message('store.heads.put', 'store', 'd2s', 'D', 'Hand the server signed heads seen '
        'elsewhere (section 6.21).', ['client', 'realm', 'heads'], **SCOPE,
        heads={'type': 'array', 'maxItems': 256, 'items': ref('signedHead')})
message('store.audit', 'store', 'd2s', 'D', 'A client admin\'s session: the realm\'s audit '
        'after the record from (section 6.17).', ['client', 'realm'], **SCOPE,
        **{'from': INT0})
message('store.auditRecords', 'store', 's2d', 'D', 'The answer to store.audit: at most 500 '
        'records after from, and the chain\'s signed head.', ['records', 'auditHead'],
        records={'type': 'array', 'maxItems': 500, 'items': ref('storeAuditRecord')},
        auditHead=ref('storeAuditHead'))
message('store.audit.ack', 'store', 'd2s', 'D', 'A client admin\'s device holds the realm\'s '
        'audit up to upTo: in a session (with client and realm) or on its subscription.',
        ['upTo'], **SCOPE, upTo=INT0)
message('store.audit.acked', 'store', 's2d', 'D', 'The answer to store.audit.ack.', ['upTo'],
        upTo=INT0)
message('store.enrollments', 'store', 'd2s', 'D', 'A client admin\'s session: the '
        'enrollment requests machines posted for the client (section 6.27).',
        ['client', 'realm'], **SCOPE)
message('store.enrollmentList', 'store', 's2d', 'D', 'The answer to store.enrollments: '
        'the requests waiting, at most 32.', ['requests'],
        requests={'type': 'array', 'maxItems': 32, 'items': {
            'type': 'object', 'required': ['id', 'realm', 'request', 'received'],
            'properties': {'id': {'type': 'string', 'pattern': '^[0-9a-f]{32}$'},
                           'realm': ref('storeId'), 'request': ref('enrollRequest'),
                           'received': ref('timestamp')}}})
message('store.enroll.answer', 'store', 'd2s', 'D', 'A client admin\'s answer to an '
        'enrollment request (section 6.27): approved with the group key file\'s locator, '
        'or refused.', ['client', 'realm', 'id', 'decision'], **SCOPE,
        id={'type': 'string', 'pattern': '^[0-9a-f]{32}$'},
        decision={'enum': ['approve', 'refuse']},
        groupKeys={'description': 'With approve: the group key file\'s locator.', **STR})
message('store.enroll.answered', 'store', 's2d', 'D', 'The answer to store.enroll.answer.',
        ['id', 'state'], id=STR, state={'enum': ['approved', 'refused']})
message('store.subscribed', 'store', 's2d', 'D', 'On GET /v1/store/subscribe: the '
        'subscription is open (section 6.17).',
        ['server', 'client', 'realm', 'mode', 'pingSeconds', 'expires'],
        server=ref('fingerprint'), **SCOPE,
        mode={'enum': ['direct', 'serverOnly', 'migrating']},
        pingSeconds=INT0, expires=ref('timestamp'),
        audit={'description': 'A client admin\'s subscription: the realm\'s last record and '
               'the last one this device acknowledged.',
               'type': 'object', 'required': ['seq', 'acknowledged'],
               'properties': {'seq': INT0, 'acknowledged': INT0}})
message('store.push', 'store', 's2d', 'D', 'On GET /v1/store/subscribe: a change of the realm '
        '(section 6.17).', ['kind', 'client', 'realm'], **SCOPE,
        kind={'enum': ['head', 'deleted', 'devices', 'admins', 'revoked', 'session_ended',
                       'alert', 'audit']},
        head=ref('storeHead'), vault=ref('vaultPath'),
        alert={'enum': ['outside_write']}, blob=ref('blob'), seen=ref('timestamp'),
        records={'type': 'array', 'maxItems': 500, 'items': ref('storeAuditRecord')},
        auditHead=ref('storeAuditHead'))
message('store.signed', 'store', 'd2s', 'D', 'A client-admin request: tsm-store-request-v1 '
        'signed by a client admin (section 6.18).',
        ['client', 'device', 'keyId', 'body', 'nonce', 'time', 'signatures'],
        client=ref('storeId'), device=STR,
        keyId={'type': 'string', 'pattern': r'^[0-9a-f]{32}$'},
        body={'description': 'The JSON text of one client-admin request.', **STR},
        nonce=ref('base64'), time=ref('timestamp'), signatures=SIGS)
message('store.realms', 'store', 'd2s', 'D', 'The client\'s realms (inside store.signed).',
        ['client'], client=ref('storeId'))
REALM_ROW = {'type': 'object', 'required': ['realm', 'storage', 'mode', 'vaults', 'bytes'],
             'properties': {'realm': ref('storeId'), 'storage': ref('storageKind'),
                            'mode': {'enum': ['direct', 'serverOnly', 'migrating']},
                            'vaults': INT0, 'bytes': INT0, 'repository': STR,
                            'parallel': {'description': 'A github realm devices may still '
                                         'write directly (section 6.20).', 'const': True},
                            'adopted': {'description': 'When a direct-access realm was '
                                        'adopted (section 6.20).', **ref('timestamp')},
                            'outsideWrites': {
                                'description': 'The outside writes seen while server-only '
                                               '(section 6.20).',
                                'type': 'array', 'items': {
                                    'type': 'object', 'required': ['vault', 'blob', 'seen'],
                                    'properties': {'vault': ref('vaultPath'),
                                                   'blob': ref('blob'),
                                                   'seen': ref('timestamp')}}}}}
COMMON['realmRow'] = {'description': '[D] A realm of a client on a tsm server (section '
                      '6.18).', **REALM_ROW}
message('store.realmList', 'store', 's2d', 'D', 'The client\'s realms.', ['realms'],
        realms={'type': 'array', 'items': ref('realmRow')},
        policy={**ref('policy'), 'description': '[D] The client\'s policy, so a device shows '
                'its limits before it asks.'},
        heads={'description': 'store.realm.adopt: the heads found (section 6.20).',
               'type': 'array', 'items': ref('storeHead')})
MIGRATION_LOSS = {'description': 'What a migration leaves behind (section 6.20): a github '
                  'realm\'s commits (null: not counted), a directory\'s kept versions older '
                  'than each head.',
                  'type': 'object', 'required': ['storage'],
                  'properties': {'storage': ref('storageKind'),
                                 'commits': {'type': ['integer', 'null'], 'minimum': 0},
                                 'versions': INT0}}
COMMON['migration'] = {
    'description': '[D] store.migration: a realm moved, or with dryRun what would be left '
                   'behind (section 6.20).',
    'type': 'object', 'required': ['realm', 'from', 'to', 'vaults', 'loss'],
    'properties': {'op': {'const': 'store.migration'}, 'realm': ref('storeId'),
                   'from': ref('storageKind'), 'to': ref('storageKind'), 'vaults': INT0,
                   'loss': MIGRATION_LOSS,
                   'realms': {'type': 'array', 'items': ref('realmRow')}}}
message('store.migration', 'store', 's2d', 'D', 'The answer to store.realm.migrate: what is '
        'left behind, and after a move the realms (section 6.20).',
        ['realm', 'from', 'to', 'vaults', 'loss'], realm=ref('storeId'),
        **{'from': ref('storageKind')}, to=ref('storageKind'), vaults=INT0,
        loss=MIGRATION_LOSS, realms={'type': 'array', 'items': ref('realmRow')})
REPO_TOKEN = dict(repository={'description': 'owner/name on GitHub.', **STR},
                  token={'description': 'A fine-grained token for it.', **STR})
message('store.realm.create', 'store', 'd2s', 'D', 'Create a realm within the policy '
        '(inside store.signed).', ['client', 'realm', 'storage'], **SCOPE,
        storage={'enum': ['local', 'object', 'github']}, **REPO_TOKEN,
        devices=ref('deviceList'))
message('store.realm.remove', 'store', 'd2s', 'D', 'Remove a realm (inside store.signed).',
        ['client', 'realm'], **SCOPE, purge=BOOL)
message('store.realm.adopt', 'store', 'd2s', 'D', 'Register a direct-access realm\'s '
        'repository as a github realm (inside store.signed, section 6.20).',
        ['client', 'realm', 'repository', 'token', 'devices'], **SCOPE, **REPO_TOKEN,
        devices={'description': 'The device lists of its vaults, each signed by a client '
                 'admin (or one list).',
                 'anyOf': [{'type': 'array', 'items': ref('deviceList'), 'minItems': 1},
                           ref('deviceList')]})
message('store.realm.serverOnly', 'store', 'd2s', 'D', 'End or allow parallel access '
        '(inside store.signed, section 6.20).', ['client', 'realm', 'on'], **SCOPE, on=BOOL)
message('store.realm.migrate', 'store', 'd2s', 'D', 'Move a realm between github and local '
        'storage (inside store.signed, section 6.20); dryRun only answers what is left '
        'behind.', ['client', 'realm', 'storage'], **SCOPE,
        storage={'enum': ['local', 'github']}, **REPO_TOKEN, dryRun=BOOL)

# ---- phase D: owner requests (section 6.18) -------------------------------
message('owner.request', 'owner', 'o2s', 'D', 'An owner request: the body signed with the '
        'owner key, or with several owner keys (context tsm-owner-request-v1, sections 6.18, '
        '6.26).', ['body', 'nonce', 'time'],
        body={'description': 'The JSON text of one owner request.', **STR},
        nonce=ref('base64'), time=ref('timestamp'),
        signature={'description': 'One owner key\'s signature (one owner key).',
                   **ref('compositeSignature')},
        signatures={'description': 'Signatures of several owner keys (section 6.26).',
                    'type': 'array', 'minItems': 1, 'maxItems': 8,
                    'items': ref('ownerSignature')})
CLIENT_ID = dict(client=ref('storeId'))
message('owner.client.create', 'owner', 'o2s', 'D', 'Add a client.',
        ['client', 'name', 'policy'], **CLIENT_ID, name=STR, policy=ref('policy'),
        admin={'description': 'Its first admin device, for a setup without invitations: '
               'the server writes admin list version 1 (section 6.18).',
               'type': 'object', 'required': ['device', 'approverKey'],
               'properties': {'device': STR, 'approverKey': ref('approverPublic')}})
message('owner.client.update', 'owner', 'o2s', 'D', 'Change a client\'s name or policy.',
        ['client'], **CLIENT_ID, name=STR, policy=ref('policy'))
message('owner.client.suspend', 'owner', 'o2s', 'D', 'Suspend a client or end it.',
        ['client', 'suspended'], **CLIENT_ID, suspended=BOOL)
message('owner.client.remove', 'owner', 'o2s', 'D', 'Remove a client.', ['client'],
        **CLIENT_ID, purge=BOOL)
USAGE = {'type': 'object', 'properties': {'bytes': INT0, 'realms': INT0, 'vaults': INT0,
                                          'devices': INT0}}
CLIENT_INFO = dict(**CLIENT_ID, name=STR, policy=ref('policy'),
                   state={'enum': ['active', 'suspended']},
                   realms={'type': 'array', 'items': ref('storeId')}, usage=USAGE)
message('owner.clientInfo', 'owner', 's2o', 'D', 'A client, as the owner sees it.',
        ['client', 'name', 'policy', 'state'], **CLIENT_INFO)
message('owner.clients', 'owner', 'o2s', 'D', 'Every client.')
message('owner.clientList', 'owner', 's2o', 'D', 'The answer to owner.clients.', ['clients'],
        clients={'type': 'array', 'items': {'type': 'object', 'properties': CLIENT_INFO}})
message('owner.realms', 'owner', 'o2s', 'D', 'The realms and their usage.', [], **CLIENT_ID)
message('owner.realmList', 'owner', 's2o', 'D', 'The answer to owner.realms.', ['realms'],
        realms={'type': 'array', 'items': {
            'type': 'object', 'required': ['client', 'realm', 'storage', 'vaults', 'bytes'],
            'properties': {**CLIENT_ID, 'realm': ref('storeId'), 'storage': ref('storageKind'),
                           'vaults': INT0, 'bytes': INT0, 'lastWrite': ref('timestamp'),
                           'mode': {'enum': ['direct', 'serverOnly', 'migrating']}}}})
message('owner.realm.map', 'owner', 'o2s', 'D', 'Map a prepared directory as a path realm.',
        ['client', 'realm', 'path'], **CLIENT_ID, realm=ref('storeId'), path=STR)
message('owner.invite.create', 'owner', 'o2s', 'D', 'An invitation for a client '
        '(section 6.19).', ['client'], **CLIENT_ID,
        expiresDays={'type': 'integer', 'minimum': 1, 'maximum': 30},
        code={'enum': ['digits', 'words']},
        via={'enum': ['direct', 'tunnel', 'e2e']}, relay=STR,
        firstRealm={'description': 'The storage kind of the client\'s first realm the owner '
                                   'chose; the device may create no other.',
                    'enum': ['local', 'github']},
        note={'description': 'The owner\'s note, shown in owner.invites.', **STR},
        again={'description': 'Invite again although the client has an admitted device or an '
                              'open invitation (a lost first device).', 'type': 'boolean'})
message('owner.invitation', 'owner', 's2o', 'D', 'The answer to owner.invite.create; the '
        'only place the code is shown.',
        ['invitation', 'link', 'code', 'expires', 'fingerprint', 'words'],
        invitation={'type': 'string', 'pattern': r'^[a-z2-7]{16}$'}, link=STR, code=STR,
        expires=ref('timestamp'), fingerprint=ref('fingerprint'), words=STR,
        identity={'description': 'The server\'s public identity key, for an invitation '
                                 'file (section 6.23).', **ref('base64')},
        serverKey=ref('serverKey'),
        via={'description': 'How devices reach the server (section 6.22).',
             'enum': ['direct', 'tunnel', 'e2e']},
        relay={'description': 'With via tunnel: the relay.', **STR})
message('owner.invites', 'owner', 'o2s', 'D', 'The invitations.', [], **CLIENT_ID)
message('owner.invitationList', 'owner', 's2o', 'D', 'The answer to owner.invites.',
        ['invitations'], invitations={'type': 'array', 'items': {
            'type': 'object', 'required': ['invitation', 'client', 'created', 'expires', 'state'],
            'properties': {'invitation': STR, **CLIENT_ID, 'created': ref('timestamp'),
                           'expires': ref('timestamp'), 'failures': INT0,
                           'state': {'enum': ['open', 'used', 'burnt', 'expired', 'revoked']},
                           'code': {'enum': ['digits', 'words']},
                           'firstRealm': {'enum': ['local', 'github']}, 'note': STR,
                           'redeemed': {
                               'description': 'Once used: the device admitted.',
                               'type': 'object',
                               'required': ['device', 'platform', 'keyId', 'at', 'realm'],
                               'properties': {'device': STR, 'platform': STR, 'keyId': STR,
                                              'address': STR, 'at': ref('timestamp'),
                                              'realm': ref('storeId')}},
                           'ended': ref('timestamp'),
                           'endReason': {'description': 'Why it ended: used, wrong_code, '
                                                        'expired, revoked, client_removed.',
                                         **STR}}}})
message('owner.invite.revoke', 'owner', 'o2s', 'D', 'Revoke an open invitation.',
        ['invitation'], invitation=STR)


# ---- phase D: deployment setups (sections 6.22-6.26) ----------------------
COMMON['serverKey'] = {
    'description': 'tsm-server-key-v1: the server link key (an X-Wing public key) signed by '
                   'the server identity key (section 6.22).',
    'type': 'object', 'required': ['server', 'key', 'created', 'signature'],
    'properties': {'server': {'$ref': '#/$defs/fingerprint'},
                   'key': {'description': 'The X-Wing public key, 1,216 bytes, base64.',
                           '$ref': '#/$defs/base64'},
                   'created': {'$ref': '#/$defs/timestamp'},
                   'signature': {'$ref': '#/$defs/compositeSignature'}}}
COMMON['ownerSignature'] = {
    'type': 'object', 'required': ['key', 'signature'],
    'properties': {'key': {'description': 'The owner key\'s fingerprint.',
                           '$ref': '#/$defs/fingerprint'},
                   'signature': {'$ref': '#/$defs/compositeSignature'}}}
message('store.serverKey', 'store', 's2d', 'D', 'The answer to GET /v1/server-key: the server '
        'link key, signed by the identity key (section 6.22).',
        ['identity', 'serverKey'],
        identity={'description': 'The server\'s public identity key.', **ref('base64')},
        serverKey=ref('serverKey'))
message('tunnel.register', 'store', 's2r', 'D', 'The first message of a server\'s outbound '
        'tunnel to a relay (section 6.22): its identity and link key, signed.',
        ['server', 'identity', 'serverKey', 'time', 'signature'], server=ref('fingerprint'),
        identity=ref('base64'), serverKey=ref('serverKey'), time=ref('timestamp'),
        signature=ref('compositeSignature'))
message('tunnel.server', 'store', 'r2d', 'D', 'The relay\'s first text message to a device on '
        'a tunnel: the server\'s registration as the relay holds it (section 6.22).',
        ['server', 'identity', 'serverKey'], server=ref('fingerprint'), identity=ref('base64'),
        serverKey=ref('serverKey'))
# What a proposal answers beside its id, body, signers, needed and expiry:
# what a signer reads and signs (section 6.26).
PROPOSAL_EXTRA = {
    'signerLabels': {'description': 'The labels of the signers\' owner keys, in the order of '
                     'signers (null for a key no longer in the set).',
                     'type': 'array', 'items': {'type': ['string', 'null']}},
    'request': {'description': 'The request body decoded, for the signers to read what it '
                'does.', 'type': 'object'},
    'nonce': {'description': 'The proposing envelope\'s nonce, which every signature covers '
              '(section 6.18).', 'type': 'string'},
    'time': {'description': 'The proposing envelope\'s time, which every signature covers.',
             **ref('timestamp')},
    'threshold': {'description': 'The signatures of different owner keys a change needs.',
                  'type': 'integer', 'minimum': 1},
    'proposedBy': {'description': 'The owner key that proposed it.', **ref('fingerprint')},
    'created': {'description': 'When it was proposed.', **ref('timestamp')},
}
message('owner.proposal', 'owner', 's2o', 'D', 'An owner request waiting for more signatures '
        '(section 6.26).', ['id', 'body', 'signers', 'needed', 'expires'],
        id={'type': 'string', 'pattern': r'^[a-z2-7]{16}$'}, body=STR,
        signers={'type': 'array', 'items': ref('fingerprint')},
        needed={'type': 'integer', 'minimum': 1}, expires=ref('timestamp'), **PROPOSAL_EXTRA)
message('owner.cosign', 'owner', 'o2s', 'D', 'Add an owner key\'s signature to a proposal '
        '(section 6.26).', ['id', 'signature'],
        id={'type': 'string', 'pattern': r'^[a-z2-7]{16}$'}, signature=ref('ownerSignature'))
message('owner.proposals', 'owner', 'o2s', 'D', 'The proposals waiting (section 6.26).')
message('owner.proposalList', 'owner', 's2o', 'D', 'The answer to owner.proposals.',
        ['proposals'], proposals={'type': 'array', 'items': {
            'type': 'object',
            'required': ['id', 'body', 'nonce', 'time', 'signers', 'needed', 'expires'],
            'properties': {'id': STR, 'body': STR,
                           'signers': {'type': 'array', 'items': ref('fingerprint')},
                           'needed': INT0, 'expires': ref('timestamp'), **PROPOSAL_EXTRA}}},
        owners={'description': 'The owner set: its keys and threshold (section 6.26).',
                'type': 'object', 'properties': {
                    'keys': {'type': 'array', 'items': {
                        'type': 'object', 'properties': {
                            'label': STR, 'publicKey': ref('base64'),
                            'fingerprint': ref('fingerprint')}}},
                    'threshold': {'type': 'integer', 'minimum': 1}}})
message('owner.keys.set', 'owner', 'o2s', 'D', 'Set the owner keys and the threshold '
        '(section 6.26); needs the old threshold.', ['keys', 'threshold'],
        keys={'type': 'array', 'minItems': 1, 'maxItems': 8, 'items': {
            'type': 'object', 'required': ['label', 'publicKey'],
            'properties': {'label': {'type': 'string', 'maxLength': 64},
                           'publicKey': {'description': 'The composite public key, base64.',
                                         **ref('base64')}}}},
        threshold={'type': 'integer', 'minimum': 1, 'maximum': 8})
message('owner.backup.run', 'owner', 'o2s', 'D', 'Write a backup now (section 6.25).', [],
        targets={'description': 'path:<folder>, object:<bucket>/<prefix> or '
                            'git:<repository>.', 'type': 'array', 'items': STR},
        sealed=BOOL,
        recipients={'description': 'Hybrid age1pq1 recipients to seal to '
                               '(else store.backupRecipients).',
                    'type': 'array', 'items': STR})
BACKUP_ROW = {'type': 'object', 'required': ['file', 'size', 'created', 'sealed'],
              'properties': {'file': STR, 'size': INT0, 'created': ref('timestamp'),
                             'sealed': BOOL, 'targets': {'type': 'array', 'items': STR}}}
message('owner.backupInfo', 'owner', 's2o', 'D', 'The answer to owner.backup.run.',
        ['file', 'size', 'created', 'sealed', 'targets'], **BACKUP_ROW['properties'])
message('owner.audit', 'owner', 'o2s', 'D', 'The audit trail\'s records, newest first, across '
        'every server instance (section 6.18).',
        target={'description': 'Only records about this: invitation, owner, head_log or blob.',
                'enum': ['invitation', 'owner', 'head_log', 'blob']},
        key={'description': 'Only records about this key (an invitation id, an owner op, '
                            '<client>/<realm>, <client>/<realm>/<blob>).', **STR},
        client={'description': 'Only records of this client.', **STR},
        since=ref('timestamp'),
        limit={'type': 'integer', 'minimum': 1, 'maximum': 1000})
message('owner.auditList', 'owner', 's2o', 'D', 'The answer to owner.audit.', ['records'],
        records={'type': 'array', 'items': {
            'type': 'object',
            'required': ['writer', 'index', 'hash', 'at', 'actor', 'target', 'outcome', 'event'],
            'properties': {'writer': STR, 'index': INT0, 'hash': STR, 'at': ref('timestamp'),
                           'actor': STR, 'target': STR, 'key': STR, 'tenant': STR,
                           'outcome': STR, 'event': STR, 'detail': STR}}})
message('owner.backups', 'owner', 'o2s', 'D', 'The backups written, newest first.')
message('owner.backupList', 'owner', 's2o', 'D', 'The answer to owner.backups.', ['backups'],
        backups={'type': 'array', 'items': BACKUP_ROW})
message('owner.admission.import', 'owner', 'o2s', 'D', 'Import an admission request file '
        '(section 6.23).', ['file'],
        file={'description': 'The .tsm-admission file\'s bytes, base64.', **ref('base64')})
message('owner.admission', 'owner', 's2o', 'D', 'The answer to owner.admission.import: the '
        'answer file for the device.', ['invitation', 'client', 'device', 'file'],
        invitation={'type': 'string', 'pattern': r'^[a-z2-7]{16}$'}, client=ref('storeId'),
        device=STR,
        file={'description': 'The .tsm-admitted file\'s bytes, base64.', **ref('base64')})
message('invite.admission', 'admin', 'a2s', 'D', 'Write the admission request file of an '
        'invitation for a server the device cannot reach (section 6.23).',
        ['id', 'invitation', 'code', 'name'], id=ref('id'),
        invitation={'description': 'The text of the invitation file <invitation>.tsm-invite '
                    '(its link, server link key statement and identity key), sealed.',
                    **SEALED},
        code={'description': 'The verification code, sealed.', **SEALED},
        name=ref('realmName'),
        create={'type': 'object', 'required': ['storage'],
                'properties': {'realm': ref('storeId'),
                               'storage': {'enum': ['local', 'object', 'github']},
                               'repository': STR}},
        token={'description': 'With create github: the repository\'s token, sealed.',
               **SEALED})
message('admissionFile', 'admin', 's2a', 'D', 'The answer to invite.admission.',
        ['id', 'file', 'name', 'invitation'], id=ref('id'),
        file={'description': 'The .tsm-admission file\'s text (armoured age).', **STR},
        name={'description': 'Its file name, <invitation>.tsm-admission.', **STR},
        invitation={'type': 'string', 'pattern': r'^[a-z2-7]{16}$'},
        words={'description': 'The server identity key\'s words, to compare.', **STR})
message('invite.import', 'admin', 'a2s', 'D', 'Import an admission answer file (section 6.23).',
        ['id', 'file', 'code', 'password'], id=ref('id'),
        file={'description': 'The .tsm-admitted file\'s text (armoured age).', **STR},
        code={'description': 'The verification code, typed again, sealed.', **SEALED},
        password={'description': 'The master password of the realm to create.', **SEALED},
        invitation={'description': 'The invitation, where several admission requests wait.',
                    'type': 'string', 'pattern': r'^[a-z2-7]{16}$'},
        name={'description': 'The realm\'s local name, when the request did not name it.',
              **ref('realmName')},
        address={'description': 'As invite.redeem\'s.', **STR})


# ---- phase D: workload machines (sections 6.27-6.32) ---------------------
GROUP_ID = {'description': 'A server group (section 6.28).', 'type': 'string',
            'pattern': r'^[a-z0-9][a-z0-9-]{2,31}$'}
COMMON['groupId'] = GROUP_ID
APPROVER_PUBLIC = {'type': 'object', 'required': ['ed25519', 'mlDsa65'],
                   'properties': {'ed25519': {'$ref': '#/$defs/base64'},
                                  'mlDsa65': {'$ref': '#/$defs/base64'}}}
COMMON['approverPublic'] = APPROVER_PUBLIC
COMMON['platformProof'] = {
    'description': 'A platform identity proof (section 6.27).', 'type': 'object',
    'required': ['kind'],
    'properties': {
        'kind': {'enum': ['token', 'aws-sts', 'aws-iid', 'gcp', 'azure', 'kubernetes']},
        'token': {'description': 'kind token: the token id.', 'type': 'string'},
        'mac': {'description': 'kind token: HMAC under the token key, base64.',
                '$ref': '#/$defs/base64'},
        'request': {'description': 'aws-sts: the SigV4-signed GetCallerIdentity request.',
                    'type': 'object', 'required': ['method', 'url', 'headers', 'body'],
                    'properties': {'method': {'const': 'POST'}, 'url': STR,
                                   'headers': {'type': 'object',
                                               'additionalProperties': STR},
                                   'body': STR}},
        'document': {'description': 'aws-iid: the instance identity document.', 'type': 'string'},
        'pkcs7': {'description': 'aws-iid: its PKCS #7 signature, base64.',
                  '$ref': '#/$defs/base64'},
        'jwt': {'description': 'gcp, azure, kubernetes: the identity token.', 'type': 'string'}}}
COMMON['enrollRequest'] = {
    'description': 'An enrollment request (sections 6.27, 9.4).', 'type': 'object',
    'required': ['format', 'version', 'group', 'device', 'identity', 'approverKey', 'slotKey',
                 'platform', 'versions', 'created', 'nonce', 'proof', 'signatures'],
    'properties': {'format': {'const': 'tsm-enrollment-request'}, 'version': {'const': 1},
                   'group': {'$ref': '#/$defs/groupId'}, 'device': STR,
                   'identity': {'description': 'The service identity public key.',
                                '$ref': '#/$defs/base64'},
                   'approverKey': {'$ref': '#/$defs/approverPublic'},
                   'slotKey': {'$ref': '#/$defs/base64'}, 'platform': STR,
                   'versions': {'$ref': '#/$defs/serviceVersions'},
                   'created': {'$ref': '#/$defs/timestamp'},
                   'nonce': {'$ref': '#/$defs/base64'},
                   'proof': {'$ref': '#/$defs/platformProof'},
                   'signatures': {'$ref': '#/$defs/signatures'}}}
COMMON['enrollBundle'] = {
    'description': 'An enrollment bundle (section 6.27): the group, its key file, its '
                   'approvers\' public keys and the relays a machine is set up from. A '
                   'deployment secret when it carries relay tokens or readToken.',
    'type': 'object', 'required': ['format', 'version', 'group', 'keyFile', 'approvers'],
    'properties': {'format': {'const': 'tsm-enrollment-bundle'}, 'version': {'const': 1},
                   'group': {'$ref': '#/$defs/groupId'},
                   'keyFile': {'description': 'The group key file\'s locator.', **STR},
                   'approvers': {'type': 'array', 'minItems': 1, 'items': {
                       'type': 'object', 'required': ['device', 'approverKey', 'slotKey'],
                       'properties': {'device': STR,
                                      'approverKey': {'$ref': '#/$defs/approverPublic'},
                                      'slotKey': {'$ref': '#/$defs/base64'}}}},
                   'relays': {'type': 'array', 'items': {
                       'type': 'object', 'required': ['relay', 'token'],
                       'properties': {'relay': STR, 'token': STR}}},
                   'readToken': STR,
                   'store': {'description': '[D] The tsm server a request may be posted '
                             'to (POST /v1/enroll).', 'type': 'object',
                             'required': ['server', 'identity', 'client', 'realm'],
                             'properties': {'server': STR,
                                            'identity': {'$ref': '#/$defs/base64'},
                                            'client': STR, 'realm': STR}},
                   'writable': {'description': '[D] Members may write the control '
                                'location; a request may be written there.', **BOOL},
                   'realmUid': {'description': '[D] The uid of the realm whose approvers '
                                'run the group (section 6.15), absent for a legacy realm.',
                                'type': 'string', 'pattern': r'^[a-z2-7]{26}$'}}}
COMMON['enrollRule'] = {
    'description': 'A rule of an enrollment policy (section 6.27): the platform, the identity '
                   'values that must all be equal, and the trust material its proofs need.',
    'type': 'object', 'required': ['platform', 'match'],
    'properties': {'platform': {'enum': ['aws', 'gcp', 'azure', 'kubernetes']},
                   'match': {'type': 'object', 'additionalProperties': STR},
                   'proofs': {'description': 'aws: the proofs taken (aws-sts, aws-iid; default '
                              'both).', 'type': 'array',
                              'items': {'enum': ['aws-sts', 'aws-iid']}},
                   'regions': {'description': 'aws-sts: the STS regions asked (default '
                               'us-east-1).', 'type': 'array', 'items': STR},
                   'certificates': {'description': 'aws-iid: the PEM certificates AWS signs '
                                    'instance identity documents with in the accepted regions.',
                                    'type': 'array', 'items': STR},
                   'jwks': {'description': 'kubernetes: the cluster\'s key set, for an issuer '
                            'that cannot be reached.', 'type': 'object'}}}
COMMON['enrollPolicy'] = {
    'description': 'tsm-enroll-policy-v1: who may join a group without a person (section '
                   '6.27).', 'type': 'object',
    'required': ['id', 'group', 'issuer', 'created', 'rules', 'tokens', 'agents', 'maxMembers',
                 'signatures'],
    'properties': {'id': STR, 'group': {'$ref': '#/$defs/groupId'}, 'issuer': STR,
                   'created': {'$ref': '#/$defs/timestamp'},
                   'expires': {'$ref': '#/$defs/timestamp'},
                   'rules': {'type': 'array', 'maxItems': 64, 'items': ref('enrollRule')},
                   'tokens': {'enum': ['approve', 'auto']},
                   'agents': {'type': 'array', 'items': {'type': 'string',
                                                         'pattern': r'^[0-9a-f]{32}$'}},
                   'maxMembers': {'type': 'integer', 'minimum': 1},
                   'confirm': {'description': 'Whether an approver confirms each enrollment '
                               'the policy covers.', **BOOL},
                   'staleAfter': {'description': 'Seconds after which a member enrolled by the '
                                  'policy that was not seen is removed (default 86400).',
                                  'type': 'integer', 'minimum': 3600},
                   'signatures': {'$ref': '#/$defs/signatures'}}}
COMMON['releaseStatement'] = {
    'description': 'tsm-release-v1: a new program version (section 6.31).', 'type': 'object',
    'required': ['id', 'scope', 'program', 'platform', 'version', 'hash', 'released',
                 'releaseKey', 'signatures'],
    'properties': {'id': STR, 'scope': STR, 'program': STR, 'platform': STR, 'version': STR,
                   'previousHash': {'type': 'string', 'pattern': r'^[0-9a-f]{64}$'},
                   'hash': {'type': 'string', 'pattern': r'^[0-9a-f]{64}$'},
                   'released': {'$ref': '#/$defs/timestamp'},
                   'releaseKey': {'type': 'string', 'pattern': r'^[0-9a-f]{32}$'},
                   'signatures': {'$ref': '#/$defs/signatures'}}}
MEMBER_ROW = {'type': 'object', 'required': ['device', 'identity', 'state'],
              'properties': {'device': STR, 'identity': ref('fingerprint'),
                             'approverKeyId': STR, 'slotKeyId': STR, 'added': ref('timestamp'),
                             'addedBy': STR,
                             'state': {'enum': ['active', 'removed', 'compromised']},
                             'versions': ref('serviceVersions'),
                             'byPolicy': {'description': 'The policy that admitted it.',
                                          'type': 'object',
                                          'required': ['policy', 'proof', 'principal'],
                                          'properties': {'policy': STR, 'proof': STR,
                                                         'principal': STR}},
                             'token': {'description': 'Its own token\'s reach, never the '
                                       'token.', **ref('tokenReach')}}}

message('groups.list', 'admin', 'a2s', 'D', 'The server groups this device approves for '
        '(section 6.28).', ['id'], id=ref('id'))
message('groups', 'admin', 's2a', 'D', 'The answer to groups.list.', ['id', 'groups'],
        id=ref('id'), groups={'type': 'array', 'items': {
            'type': 'object', 'required': ['group', 'members', 'control'],
            'properties': {'group': ref('groupId'), 'members': INT0, 'control': STR,
                           'vaults': {'type': 'array', 'items': ref('storeName')},
                           'policy': STR, 'layout': ref('layout'), 'readOnly': BOOL,
                           'profile': {**SECURITY_PROFILE,
                                       'description': 'The security profile its members '
                                       'take (section 6.12): its key file\'s statement for '
                                       'the group, production without one.'},
                           'pins': {
                               'description': 'The pins the approvers wrote for the group\'s '
                               'grants (section 6.31).', 'type': 'array', 'items': {
                                   'type': 'object', 'required': ['grantId', 'state'],
                                   'properties': {
                                       'grantId': STR,
                                       'state': {'type': 'string', 'pattern':
                                                 r'^[0-9a-f]{64}( folder:[0-9a-f]{64})?$'},
                                       'by': STR, 'at': ref('timestamp')}}},
                           'store': {
                               'description': 'The tsm server machines post their requests '
                               'to (section 6.27).', 'type': 'object',
                               'required': ['server', 'client', 'realm'],
                               'properties': {'server': STR, 'client': STR, 'realm': STR}},
                           'tokenRepositories': {
                               'description': 'What a member\'s own token must reach.',
                               'type': 'array', 'items': STR},
                           'move': {
                               'description': 'A move of its key file in progress.',
                               'type': 'object', 'required': ['from', 'followed'],
                               'properties': {
                                   'from': {'description': 'The old key file, a pointer '
                                            'until every member followed.', **STR},
                                   'followed': {'type': 'array', 'items': STR}}}}}})
message('group.create', 'admin', 'a2s', 'D', 'Create a server group with its key file '
        '(section 6.28).', ['id', 'group'], id=ref('id'),
        group=ref('groupId'),
        control={'description': 'The group\'s control location; absent: the primary\'s '
                 'folder.', **STR}, layout=ref('layout'),
        vaults={'type': 'array', 'items': ref('storeName')},
        readOnly={'description': 'Members write to no repository. Default true.', **BOOL},
        store={'description': 'The tsm server machines post their requests to '
               '(POST /v1/enroll); this device is an admin of its client.',
               'type': 'object',
               'required': ['server', 'client', 'realm', 'serverIdentity'],
               'properties': {'server': STR, 'client': STR, 'realm': STR,
                              'serverIdentity': ref('base64')}},
        relays={'description': 'The relay servers (`tsm:<url>`) whose mailboxes carry the '
                'members\' waiting requests, audit and enrollment requests; their instance '
                'tokens go into the group key file.', 'type': 'array', 'items': STR},
        password={'description': 'The master password (tsm).', **SEALED})
message('group.vaults.set', 'admin', 'a2s', 'D', 'Set the vaults a server group serves '
        '(section 6.28): the group key file written again.', ['id', 'group', 'vaults'],
        id=ref('id'), group=ref('groupId'),
        vaults={'type': 'array', 'items': ref('storeName')},
        password={'description': 'The master password (tsm).', **SEALED})
message('group.bundle', 'admin', 'a2s', 'D', 'The enrollment bundle of a group '
        '(section 6.27): what a machine is set up from by E2 or E3.', ['id', 'group'],
        id=ref('id'), group=ref('groupId'),
        readToken={'description': 'A GitHub token members read the key file with, carried '
                   'in the bundle (a deployment secret).', **STR})
message('enrollBundle', 'admin', 's2a', 'D', 'The answer to group.bundle.', ['id', 'bundle'],
        id=ref('id'), bundle=ref('enrollBundle'))
message('group.enrollments', 'admin', 'a2s', 'D', 'The enrollment requests waiting for this '
        'approver (section 6.27); the mailboxes are read first.', ['id'], id=ref('id'),
        group=ref('groupId'))
message('groupEnrollments', 'admin', 's2a', 'D', 'The answer to group.enrollments.',
        ['id', 'requests'], id=ref('id'), requests={'type': 'array', 'items': {
            'type': 'object',
            'required': ['id', 'group', 'device', 'proof', 'covered', 'received', 'via',
                         'words'],
            'properties': {'id': {'type': 'string', 'pattern': '^[0-9a-f]{32}$'},
                           'group': ref('groupId'), 'device': STR,
                           'proof': {'enum': ['none', 'token', 'aws-sts', 'aws-iid', 'gcp',
                                              'azure', 'kubernetes']},
                           'covered': BOOL, 'platform': STR, 'created': ref('timestamp'),
                           'received': ref('timestamp'),
                           'via': {'enum': ['mailbox', 'file', 'answer', 'store',
                                            'control']},
                           'words': STR, 'versions': ref('serviceVersions'),
                           'identity': {'description': 'What its platform proof showed.',
                                        'type': 'object', 'additionalProperties': STR},
                           'policy': {'description': 'The policy that covers it.', **STR}}}})
message('group.members', 'admin', 'a2s', 'D', 'A group\'s members (section 6.28).',
        ['id', 'group'], id=ref('id'), group=ref('groupId'))
message('groupMembers', 'admin', 's2a', 'D', 'The answer to group.members.',
        ['id', 'group', 'members'], id=ref('id'), group=ref('groupId'),
        members={'type': 'array', 'items': MEMBER_ROW})
message('group.member.remove', 'admin', 'a2s', 'D', 'Remove one member of a group '
        '(section 6.28).', ['id', 'group', 'device'], id=ref('id'), group=ref('groupId'),
        device=STR, password={'description': 'The master password (tsm).', **SEALED})
message('group.member.token.set', 'admin', 'a2s', 'D', 'Check a member\'s own GitHub '
        'token and seal it to that member in the group key file (section 6.28).',
        ['id', 'group', 'device'], id=ref('id'), group=ref('groupId'), device=STR,
        token={'description': 'The token, sealed under the bundle key; absent with clear.',
               **SEALED},
        allowWrite={'description': 'Take a token that can write for a read-only group.',
                    **BOOL},
        check={'description': 'Check only, write nothing.', **BOOL},
        clear={'description': 'Take the member\'s own token out.', **BOOL},
        password={'description': 'The master password (tsm).', **SEALED})
message('group.control.move', 'admin', 'a2s', 'D', 'Move a group\'s key file to another '
        'control location (section 6.28); its members follow the pointer left at the old '
        'place.', ['id', 'group', 'control', 'layout'], id=ref('id'), group=ref('groupId'),
        control={'description': 'A github: or file: folder, never the primary\'s.', **STR},
        layout=ref('layout'),
        password={'description': 'The master password (tsm).', **SEALED})
message('group.policy.set', 'admin', 'a2s', 'D', 'Set or remove a group\'s enrollment policy '
        '(section 6.27); the service signs it with this device\'s approver key.',
        ['id', 'group'], id=ref('id'), group=ref('groupId'),
        policy={'description': 'The policy\'s rules and settings; absent: removed.',
                'type': 'object', 'required': ['rules', 'maxMembers'], 'properties': {
                    'rules': {'type': 'array', 'items': ref('enrollRule')},
                    'tokens': {'enum': ['approve', 'auto']},
                    'agents': {'type': 'array', 'items': STR},
                    'maxMembers': {'type': 'integer', 'minimum': 1},
                    'expires': ref('timestamp'), 'confirm': BOOL,
                    'staleAfter': {'type': 'integer', 'minimum': 3600}}},
        password={'description': 'The master password (tsm).', **SEALED})
message('group.token.create', 'admin', 'a2s', 'D', 'An enrollment token for a group '
        '(section 6.27).', ['id', 'group'], id=ref('id'), group=ref('groupId'),
        ttlMinutes={'type': 'integer', 'minimum': 1, 'maximum': 1440})
message('enrollToken', 'admin', 's2a', 'D', 'The answer to group.token.create; the only '
        'place the token is shown.', ['id', 'token', 'expires'], id=ref('id'),
        token={'type': 'string', 'pattern': r'^tsmenroll1\.'}, expires=ref('timestamp'))
message('group.enroll.answer', 'admin', 'a2s', 'D', 'Approve or refuse a waiting enrollment '
        '(section 6.27).', ['id', 'group', 'request', 'decision'], id=ref('id'),
        group=ref('groupId'), request=STR, decision={'enum': ['approve', 'refuse']})
message('group.releaseKey.set', 'admin', 'a2s', 'D', 'Register or remove a release key for '
        'a group (section 6.31).', ['id', 'group', 'keyId'], id=ref('id'),
        group=ref('groupId'), keyId={'type': 'string', 'pattern': r'^[0-9a-f]{32}$'},
        key=ref('approverPublic'),
        scope={'type': 'object', 'properties': {
            'programs': {'type': 'array', 'items': STR}, 'expires': ref('timestamp')}},
        remove=BOOL, password={'description': 'The master password (tsm).', **SEALED})
message('state.seal', 'admin', 'a2s', 'D', 'Seal this server group member\'s data '
        'directory under a cloud KMS key into a store, and again after each change, where its '
        'group allows sealed state; remove stops it (section 6.31). Answered ok {bytes?}.',
        ['id'], id=ref('id'),
        to={'description': 'The KMS key: aws:<key id or ARN>, gcp:<key name>, azure:<key URL>.',
            'type': 'string', 'pattern': r'^(aws|gcp|azure):.+'},
        store={'description': 'Where it is kept: file:<path>, s3://<bucket>/<key>, ssm:<name>, '
                              'k8s-secret:<namespace>/<name>.',
               'type': 'string', 'pattern': r'^(file:|s3://|ssm:|k8s-secret:).+'},
        kmsEndpoint={'description': 'Another KMS endpoint (a VPC endpoint, an emulator).',
                     'type': 'string'},
        remove=BOOL)
RELEASE_HASH = {'type': 'string', 'pattern': r'^[0-9a-f]{64}( folder:[0-9a-f]{64})?$'}
message('group.pin.set', 'admin', 'a2s', 'D', 'Write the pin of a group grant into the '
        'group key file by hand: the program\'s pinned state the members compare it with, '
        'or remove (section 6.31). Answered ok {version}.', ['id', 'group', 'grantId'],
        id=ref('id'), group=ref('groupId'), grantId=STR, state=RELEASE_HASH, remove=BOOL,
        password={'description': 'The master password (tsm).', **SEALED})
message('group.profile', 'admin', 'a2s', 'D', 'Set the security profile every member of a '
        'server group takes that has no statement of its own: a statement for the group\'s '
        'host (group:<group>) in its key file, signed; the vaults the profile may not serve '
        'leave the file in the same write; a development profile with the master password '
        'typed again (sections 6.12, 6.28). Answered ok {profile, version, removed?}.',
        ['id', 'group', 'profile'], id=ref('id'), group=ref('groupId'),
        profile=SECURITY_PROFILE,
        password={'description': 'The master password, typed again (a development '
                  'profile).', **SEALED})
PCR_STATE = {'description': 'A PCR state: pcr<n>:<96 hex>, the index ascending (section '
                           '6.11).',
             'type': 'string', 'pattern': r'^pcr\d{1,2}:[0-9a-f]{96}( pcr\d{1,2}:[0-9a-f]{96})*$'}
message('group.enclave.get', 'admin', 'a2s', 'D', 'The group\'s expected Nitro enclave '
        '(section 6.11). Answered enclave.', ['id', 'group'], id=ref('id'),
        group=ref('groupId'))
message('group.enclave.set', 'admin', 'a2s', 'D', 'Write the group\'s expected Nitro enclave '
        'into its key file: the KMS key, its region, the parent instance\'s role; an enclave '
        'release statement\'s measurements as the next image (the current one when there is '
        'none); the update finished or called off; or the expectation removed (section 6.11). '
        'Answered ok {version, enclave?}.', ['id', 'group'], id=ref('id'), group=ref('groupId'),
        kmsKey={'description': 'The KMS key\'s ARN.', **STR},
        region=STR,
        principal={'description': 'The parent instance\'s role ARN.', **STR},
        release={'description': 'An enclave release statement (platform nitro, section 6.31).',
                 'type': 'object'},
        finish=BOOL, cancelNext=BOOL, remove=BOOL,
        password={'description': 'The master password (tsm).', **SEALED})
message('enclave', 'admin', 's2a', 'D', 'Answers group.enclave.get: the group\'s expected '
        'enclave, absent when it has none (section 6.11).', ['id'], id=ref('id'),
        enclave={'type': 'object', 'required': ['kmsKey', 'region', 'principal', 'current'],
                 'properties': {
                     'kmsKey': STR, 'region': STR, 'principal': STR,
                     'current': {'description': 'The current image\'s PCR state; empty '
                                                'before one is set.',
                                 'anyOf': [PCR_STATE, {'const': ''}]},
                     'currentVersion': STR, 'next': PCR_STATE, 'nextVersion': STR,
                     'by': STR, 'at': ref('timestamp')}})
message('host.confidential.get', 'admin', 'a2s', 'D', 'What the approvers expect of the '
        'confidential server host (section 6.11). Answered confidential.', ['id', 'host'],
        id=ref('id'), host=STR)
CVM_MINIMUM_TCB = {
    'description': 'SEV-SNP: the least SPL each named TCB component must report; {} none.',
    'type': 'object', 'propertyNames': {'enum': ['bl', 'tee', 'snp', 'ucode', 'fmc']},
    'additionalProperties': {'type': 'integer', 'minimum': 0, 'maximum': 255}}
CVM_ACCEPTED_STATUSES = {
    'description': 'TDX: the TCB statuses accepted; [] every status but Revoked.',
    'type': 'array', 'items': {'enum': [
        'UpToDate', 'SWHardeningNeeded', 'ConfigurationNeeded',
        'ConfigurationAndSWHardeningNeeded', 'OutOfDate', 'OutOfDateConfigurationNeeded']}}
message('host.confidential.set', 'admin', 'a2s', 'D', 'Write what the approvers expect of '
        'the confidential server host into its key file: its platform; a confidential release '
        'statement\'s launch measurement as the next image (the current one when there is '
        'none); the update finished or called off; the host data its launcher sets; the '
        'escrow of its slot key, asked of it over its approval link; what its approvers '
        'accept of its platform\'s TCB and collateral; or the confidential '
        'release removed, the slot key given back first (section 6.11). Answered '
        'confidential.', ['id', 'host'], id=ref('id'), host=STR, platform=CVM_PLATFORM,
        release={'description': 'A confidential release statement (platform sev-snp or tdx, '
                 'section 6.31).', 'type': 'object'},
        finish=BOOL, cancelNext=BOOL,
        hostData={'description': 'Hex, 48 bytes at most; empty: not checked.',
                  'type': 'string', 'pattern': '^([0-9a-fA-F]{2}){0,48}$'},
        minimumTcb=CVM_MINIMUM_TCB, acceptedTcbStatuses=CVM_ACCEPTED_STATUSES,
        requireCollateral={'description': 'Refuse the release when the platform\'s '
                           'collateral cannot be had or does not hold.', 'type': 'boolean'},
        releaseServer={'description': 'The tsm server that releases the slot key too, the '
                       'escrow kept there in the realm named (this device a client admin of '
                       'the client); false: no tsm server any more (its escrow removed).',
                       'oneOf': [{'type': 'object',
                                  'required': ['address', 'client', 'realm', 'serverIdentity'],
                                  'properties': {'address': STR, 'client': STR, 'realm': STR,
                                                 'serverIdentity': STR}},
                                 {'const': False}]},
        escrow=BOOL, remove=BOOL,
        password={'description': 'The master password (tsm).', **SEALED})
message('confidential', 'admin', 's2a', 'D', 'Answers host.confidential.get and '
        'host.confidential.set: what the approvers expect, absent when nothing; never the '
        'slot key, only whether it is escrowed (section 6.11).', ['id'], id=ref('id'),
        confidential={'type': 'object', 'required': ['platform', 'escrowed'],
                      'properties': {
                          'platform': CVM_PLATFORM, 'current': CVM_STATE,
                          'currentVersion': STR, 'next': CVM_STATE, 'nextVersion': STR,
                          'hostData': STR,
                          'tcb': {'type': 'object', 'properties': {
                              'minimum': CVM_MINIMUM_TCB,
                              'accepted': CVM_ACCEPTED_STATUSES,
                              'required': BOOL}},
                          'releaseServer': {'type': 'object', 'properties': {
                              'address': STR, 'client': STR, 'realm': STR,
                              'identity': STR}},
                          'escrowed': BOOL, 'by': STR,
                          'at': ref('timestamp')}})
CVM_HOST = {'description': 'The confidential server (its host name).', 'type': 'string',
            'pattern': '^[A-Za-z0-9._-]{1,128}$'}
message('confidential.challenge', 'store', 'd2s', 'D', 'POST /v1/confidential/challenge: a '
        'confidential server asks a single-use challenge for its release request (section '
        '6.11).')
message('confidential.challenged', 'store', 's2d', 'D', 'The answer to '
        'confidential.challenge: the server\'s fingerprint and the nonce (base64url) the '
        'evidence binds, open until expires (two minutes).', ['server', 'nonce', 'expires'],
        server=STR, nonce=STR, expires=ref('timestamp'))
message('confidential.release', 'store', 'd2s', 'D', 'POST /v1/confidential/release: a '
        'confidential server\'s release request, its evidence binding '
        'SHA-256(lps(tsm-cvm-server-release-v1) || lps(server) || lps(nonce)) in place of an '
        'approval link\'s handshake hash (section 6.11); public, answered '
        'confidential.released or error denied with the reason.',
        ['client', 'realm', 'host', 'nonce', 'platform', 'evidence', 'recipient', 'version'],
        client=ref('storeId'), realm=STR, host=CVM_HOST, nonce=STR, platform=CVM_PLATFORM,
        evidence=STR, certificates=CVM_CERTIFICATES, azure=CVM_AZURE,
        recipient={'description': 'A hybrid age recipient (age1pq1...).', **STR},
        version=STR)
message('confidential.released', 'store', 's2d', 'D', 'The slot key released by the tsm '
        'server: an age file to the guest\'s one-time recipient, and the expected state its '
        'evidence matched.', ['sealed', 'state'], sealed=STR, state=CVM_STATE)
message('confidential.set', 'store', 'd2s', 'D', 'A client admin\'s signed request: keep a '
        'confidential server\'s expectation with its escrowed slot key in one of the '
        'client\'s realms, released by the server too (section 6.11).',
        ['client', 'realm', 'host', 'expectation'], client=ref('storeId'), realm=STR,
        host=CVM_HOST, expectation={'description': 'The expectation as the key file holds it, '
                                    'with slotSecret (base64, 32 bytes).', 'type': 'object'})
for _op, _what in [('confidential.get', 'what is kept for the server, never its slot key'),
                   ('confidential.remove', 'remove the server\'s escrow')]:
    message(_op, 'store', 'd2s', 'D', f'A client admin\'s signed request: {_what}.',
            ['client', 'realm', 'host'], client=ref('storeId'), realm=STR, host=CVM_HOST)
message('confidential.list', 'store', 'd2s', 'D', 'A client admin\'s signed request: every '
        'confidential server whose escrow the client keeps.', ['client'],
        client=ref('storeId'))
message('confidential.done', 'store', 's2d', 'D', 'The answer to confidential.set, .get and '
        '.remove: the expectation in its public form (escrowed, never the slot key).',
        ['realm', 'host'], realm=STR, host=STR, confidential={'type': 'object'},
        removed=BOOL)
message('confidential.listed', 'store', 's2d', 'D', 'The answer to confidential.list.',
        ['servers'], servers={'type': 'array', 'items': {
            'type': 'object', 'required': ['realm', 'host'],
            'properties': {'realm': STR, 'host': STR, 'confidential': {'type': 'object'}}}})
IMAGE_DIGEST = {'type': 'string', 'pattern': r'^sha256:[0-9a-f]{64}$'}
RELEASE_STATEMENT = {
    'description': 'The release statement tsm-release-v1 (section 9.4) with its signatures; '
                   'platform oci: an image release, program the image repository, hashes '
                   'image digests and images the further digests of the build; platform '
                   'nitro: an enclave release, program the enclave image\'s name, hashes PCR '
                   'states (section 6.11).',
    'type': 'object',
    'required': ['id', 'program', 'platform', 'version', 'hash', 'released', 'releaseKey',
                 'signatures'],
    'properties': {
        'id': {'type': 'string', 'pattern': r'^[A-Za-z0-9._-]{1,128}$'},
        'scope': STR, 'program': {'type': 'string', 'minLength': 1},
        'platform': {'type': 'string', 'pattern': r'^((linux|macos|windows)-[a-z0-9]+|oci|nitro)$'},
        'version': {'type': 'string', 'minLength': 1},
        'previousHash': {'oneOf': [RELEASE_HASH, IMAGE_DIGEST, PCR_STATE]},
        'hash': {'oneOf': [RELEASE_HASH, IMAGE_DIGEST, PCR_STATE]},
        'images': {'type': 'array', 'items': IMAGE_DIGEST},
        'released': ref('timestamp'),
        'releaseKey': {'type': 'string', 'pattern': r'^[0-9a-f]{32}$'},
        'signatures': ref('signatures')}}
RELEASE_KEY_SCOPE = {'type': 'object', 'properties': {
    'programs': {'type': 'array', 'items': STR}, 'expires': ref('timestamp')}}
message('group.release.publish', 'admin', 'a2s', 'D', 'Publish a release statement for a '
        'group: checked against the group\'s release keys and written into its control '
        'location (section 6.31).', ['id', 'group', 'release'], id=ref('id'),
        group=ref('groupId'), release=RELEASE_STATEMENT,
        password={'description': 'The master password (tsm).', **SEALED})
message('host.releaseKey.set', 'admin', 'a2s', 'D', 'Register or remove a release key for '
        'a host that is no group member: in a server\'s key file, else in the primary '
        '(section 6.31); host * for every host whose release keys live in the primary. '
        'Answered ok {where}.', ['id', 'host', 'keyId'], id=ref('id'),
        host=STR, keyId={'type': 'string', 'pattern': r'^[0-9a-f]{32}$'},
        key=ref('approverPublic'), scope=RELEASE_KEY_SCOPE, remove=BOOL,
        password={'description': 'The master password (tsm).', **SEALED})
message('host.release.publish', 'admin', 'a2s', 'D', 'Publish a release statement for a '
        'host that is no group member: checked against its release keys and written to '
        'releases/<host>/ in a server\'s control location or beside the primary (section '
        '6.31); host * to releases/_all/ for every such host. Answered ok {path}.',
        ['id', 'host', 'release'], id=ref('id'), host=STR,
        release=RELEASE_STATEMENT,
        password={'description': 'The master password (tsm).', **SEALED})
RELEASE_KEY_ROW = {'type': 'object', 'required': ['keyId', 'programs'], 'properties': {
    'group': ref('groupId'), 'host': STR,
    'keyId': {'type': 'string', 'pattern': r'^[0-9a-f]{32}$'},
    'programs': {'type': 'array', 'items': STR}, 'expires': ref('timestamp'),
    'added': ref('timestamp'), 'addedBy': STR}}
RELEASE_ROW = {'type': 'object', 'required': ['host', 'time'], 'properties': {
    'host': STR, 'time': ref('timestamp'), 'release': STR, 'version': STR,
    'releaseKey': STR, 'program': STR, 'group': STR, 'target': STR, 'grantId': STR}}
message('releaseKeys.list', 'admin', 'a2s', 'D', 'The release keys this approver can read '
        'and the statements of the last 90 days: published from this device, taken by the '
        'hosts whose audit it holds (section 6.31).', ['id'], id=ref('id'))
message('releaseKeys', 'admin', 's2a', 'D', 'The answer to releaseKeys.list.',
        ['id', 'keys', 'published', 'taken'], id=ref('id'),
        keys={'type': 'array', 'items': RELEASE_KEY_ROW},
        published={'type': 'array', 'items': RELEASE_ROW},
        taken={'type': 'array', 'items': RELEASE_ROW})
message('grants.prepare', 'admin', 'a2s', 'D', 'Approve the next version of pinned grants '
        'ahead of the deploy (section 7.3): this host\'s own kept in its trust material, a '
        'server\'s or a group\'s written into its key file. Answered ok {grants}.',
        ['id', 'hash'], id=ref('id'), host=STR, grantId=STR, program=STR,
        hash={'oneOf': [RELEASE_HASH, IMAGE_DIGEST]})
message('enrollment_refused', 'admin', 's2a', 'D', 'Event: an enrollment request was '
        'refused and audited (section 6.27): its token expired, used or unknown, its group '
        'unknown or its signature bad.', ['group', 'device', 'reason', 'message'],
        group=ref('groupId'), device=STR,
        reason={'enum': ['format', 'signature', 'group', 'enroll_token', 'enroll_policy',
                         'platform']},
        message=STR)
message('enrollment_admitted', 'admin', 's2a', 'D', 'Event: an enrollment agent admitted a '
        'machine under the group\'s policy, without a person (section 6.27).',
        ['group', 'device', 'policy', 'proof'], group=ref('groupId'), device=STR,
        policy=STR,
        proof={'enum': ['token', 'aws-sts', 'aws-iid', 'gcp', 'azure', 'kubernetes']},
        identity={'description': 'What the proof showed.', 'type': 'object',
                  'additionalProperties': STR})
message('group_member_stale', 'admin', 's2a', 'D', 'Event: a member a policy admitted went '
        'unseen for the policy\'s staleAfter and was removed (section 6.27).',
        ['group', 'device'], group=ref('groupId'), device=STR)
message('enrollment_needed', 'admin', 's2a', 'D', 'Event: an enrollment request waits for '
        'this approver (section 6.27).', ['group', 'request', 'device', 'proof', 'covered'],
        group=ref('groupId'), request=STR, device=STR,
        proof={'enum': ['none', 'token', 'aws-sts', 'aws-iid', 'gcp', 'azure', 'kubernetes']},
        covered={'description': 'The group\'s policy covers it.', **BOOL},
        identity={'description': 'What the proof showed (account, role, namespace, ...).',
                  'type': 'object', 'additionalProperties': STR})
message('enroll.request', 'store', 'd2s', 'D', 'POST /v1/enroll: an enrollment request '
        '(section 6.27), kept for the client\'s admins.', ['request', 'client', 'realm'],
        request=ref('enrollRequest'),
        client=ref('storeId'), realm=ref('storeId'))
# ---- [D] the tenant key service (section 6.33) -----------------------------
KEY_PATH = {'description': '<realm>/<vault>/<key> (key.importKey and key.import also take '
            '<realm>/<vault> for the vault\'s default key).', 'type': 'string',
            'pattern': '^[a-z0-9][a-z0-9._-]{0,63}/[a-z0-9][a-z0-9._-]{0,63}(/[a-z0-9][a-z0-9._-]{0,63})?$'}
KEY_REQUEST_ID = {'description': 'The caller\'s request id, recorded in the realm\'s audit '
                  '(also as X-Request-Id).', 'type': 'string', 'minLength': 1, 'maxLength': 128}
KEY_FIELDS = dict(client=ref('storeId'), key=KEY_PATH, requestId=KEY_REQUEST_ID)
message('key.wrap', 'store', 'd2s', 'D', 'POST /v1/keys: wrap a data key with the key\'s current '
        'version (grant encrypt; not idempotent).', ['client', 'key', 'plaintext'],
        **KEY_FIELDS, plaintext={'description': '1 to 4096 bytes.', **ref('base64')})
message('key.unwrap', 'store', 'd2s', 'D', 'POST /v1/keys: unwrap with the version that '
        'wrapped it (grant decrypt; idempotent).', ['client', 'key', 'ciphertext'],
        **KEY_FIELDS, ciphertext=ref('base64'))
for _op, _what in [('key.version', 'the key\'s metadata (grant read)'),
                   ('key.status', 'the key\'s state (grant read)'),
                   ('key.importKey', 'the vault\'s RSA import key (grant import)'),
                   ('key.confirm', 'enable this principal\'s pending import (grant import)'),
                   ('key.discard', 'discard this principal\'s pending import (grant import)')]:
    message(_op, 'store', 'd2s', 'D', f'POST /v1/keys: {_what}.', ['client', 'key'], **KEY_FIELDS)
message('key.rotate', 'store', 'd2s', 'D', 'POST /v1/keys (grant rotate), or a client admin\'s '
        'signed request: a new current version, the older ones kept for unwrap.',
        ['client', 'key'], **KEY_FIELDS)
message('key.import', 'store', 'd2s', 'D', 'POST /v1/keys: an AES-256 key wrapped for the vault\'s '
        'import key (CKM_RSA_AES_KEY_WRAP, OAEP SHA-256), pending until confirmed (grant '
        'import).', ['client', 'key', 'kid', 'wrapped'], **KEY_FIELDS, kid=STR,
        wrapped=ref('base64'))
KEY_VERSION = {'type': 'object', 'required': ['version', 'state'],
               'properties': {'version': {'type': 'integer', 'minimum': 1},
                              'created': ref('timestamp'),
                              'state': {'enum': ['enabled', 'destroyed']}}}
KEY_STATE = {'enum': ['enabled', 'disabled', 'deleted', 'pending']}
message('key.answer', 'store', 's2d', 'D', 'The answer to a key service request: the members '
        'its operation names (section 6.33).', [], requestId=KEY_REQUEST_ID, key=STR,
        version={'type': 'integer', 'minimum': 1}, ciphertext=ref('base64'),
        plaintext=ref('base64'), state=KEY_STATE, current={'type': 'integer', 'minimum': 1},
        versions={'type': 'array', 'items': KEY_VERSION}, created=ref('timestamp'),
        updated=ref('timestamp'), vault=STR, kid=STR,
        algorithm={'const': 'CKM_RSA_AES_KEY_WRAP'}, oaepHash={'const': 'sha256'},
        jwk={'type': 'object', 'required': ['kty', 'n', 'e'],
             'properties': {'kty': {'const': 'RSA'}, 'kid': STR, 'alg': STR, 'use': STR,
                            'n': STR, 'e': STR}},
        expires=ref('timestamp'), discarded={'const': True})
KEY_TRUST = {'type': 'object', 'required': ['id', 'kind'],
             'properties': {'id': {'type': 'string', 'pattern': '^[a-z0-9][a-z0-9._-]{0,63}$'},
                            'kind': {'enum': ['oidc', 'aws']}, 'issuer': STR, 'subject': STR,
                            'audience': STR, 'account': STR, 'role': STR}}
KEY_OPS = {'type': 'array', 'minItems': 1, 'uniqueItems': True,
           'items': {'enum': ['encrypt', 'decrypt', 'read', 'rotate', 'import']}}
message('key.list', 'store', 'd2s', 'D', 'A client admin\'s signed request: the keys, their '
        'grants and the trusts (section 6.33).', ['client'], client=ref('storeId'))
for _op, _what in [('key.create', 'a new AES-256 key at the path, enabled'),
                   ('key.disable', 'revoke the key: refused key_disabled until enabled'),
                   ('key.enable', 'enable a disabled key again')]:
    message(_op, 'store', 'd2s', 'D', f'A client admin\'s signed request: {_what}.',
            ['client', 'key'], **KEY_FIELDS)
message('key.delete', 'store', 'd2s', 'D', 'A client admin\'s signed request: delete the key, '
        'confirmed by naming its path again; a tombstone stays (state deleted).',
        ['client', 'key', 'confirm'], **KEY_FIELDS, confirm=STR)
message('key.trust.set', 'store', 'd2s', 'D', 'A client admin\'s signed request: trust a '
        'workload identity (an OIDC issuer, subject and audience, or an AWS account and role).',
        ['client', 'trust'], client=ref('storeId'), trust=KEY_TRUST, requestId=KEY_REQUEST_ID)
message('key.trust.remove', 'store', 'd2s', 'D', 'A client admin\'s signed request: remove a '
        'trust and its grants.', ['client', 'id'], client=ref('storeId'), id=STR,
        requestId=KEY_REQUEST_ID)
message('key.grant.set', 'store', 'd2s', 'D', 'A client admin\'s signed request: grant a trust '
        'operations on one key.', ['client', 'key', 'principal', 'ops'], **KEY_FIELDS,
        principal=STR, ops=KEY_OPS)
message('key.grant.revoke', 'store', 'd2s', 'D', 'A client admin\'s signed request: revoke a '
        'trust\'s grant on one key, at once.', ['client', 'key', 'principal'], **KEY_FIELDS,
        principal=STR)
message('key.done', 'store', 's2d', 'D', 'The answer to a client admin\'s key request: what it '
        'changed.', [], key=STR, state=KEY_STATE, version={'type': 'integer', 'minimum': 1},
        current={'type': 'integer', 'minimum': 1}, versions={'type': 'array', 'items': KEY_VERSION},
        created=ref('timestamp'), updated=ref('timestamp'), principal=STR, ops=KEY_OPS,
        revoked=STR, trust=KEY_TRUST, removed=STR)
message('key.listed', 'store', 's2d', 'D', 'The answer to key.list.', ['keys', 'trusts'],
        keys={'type': 'array', 'items': {'type': 'object', 'required': ['key', 'state'],
                                         'properties': {'key': STR, 'state': KEY_STATE,
                                                        'current': {'type': 'integer'},
                                                        'versions': {'type': 'array',
                                                                     'items': KEY_VERSION},
                                                        'created': ref('timestamp'),
                                                        'updated': ref('timestamp'),
                                                        'grants': {'type': 'object',
                                                                   'additionalProperties': KEY_OPS}}}},
        trusts={'type': 'array', 'items': KEY_TRUST})
message('enroll.accepted', 'store', 's2d', 'D', 'The answer to enroll.request.',
        ['id', 'state'], id=STR, state={'enum': ['waiting', 'approved', 'refused']})
message('enroll.status', 'store', 'd2s', 'D', 'Ask after an enrollment request.',
        ['id'], id=STR)
message('enroll.state', 'store', 's2d', 'D', 'The answer to enroll.status.',
        ['id', 'state'], id=STR, state={'enum': ['waiting', 'approved', 'refused',
                                                 'expired']},
        groupKeys={'description': 'With approved: the group key file\'s locator.', **STR})
message('gateway.auth', 'store', 'd2s', 'D', 'POST /v1/session at a network gateway: a '
        'platform identity proof (section 6.30).', ['proof', 'nonce'],
        proof=ref('platformProof'), nonce=ref('base64_32'))
message('gateway.session', 'store', 's2d', 'D', 'The answer to gateway.auth.',
        ['token', 'expires', 'subject', 'identity', 'group', 'tls', 'signature'], token=STR,
        expires=ref('timestamp'), subject=STR,
        identity={'description': 'The gateway member\'s public identity key.',
                  **ref('base64')},
        group={'description': 'The tsm-groupmembers-v1 statement naming it.', 'type': 'object'},
        tls={'description': 'The SHA-256 (hex) of the TLS certificate the member serves; '
             'the function talks on only over a connection with that certificate.',
             'type': 'string', 'pattern': '^[0-9a-f]{64}$'},
        signature=ref('compositeSignature'))


# The answers of the admin authentication (section 6.2): no events.
AUTH_ANSWERS = {'challenge', 'authed', 'claimed', 'identity'}


def schema_for(op, endpoint, direction, phase, description, required, also, properties):
    props = {'op': {'const': op}, **properties}
    if endpoint == 'admin' and direction == 'a2s' and 'id' in props and 'realm' not in props:
        # [D] Every admin request may name the realm it concerns (section 6.15).
        props['realm'] = {'description': '[D] The realm (its local name); default the '
                          'device\'s default realm (section 6.15).', **ref('realmName')}
    if (endpoint == 'admin' and direction == 's2a' and 'id' not in props
            and 'realm' not in props and op not in AUTH_ANSWERS):
        # [D] An event of a further realm names it (section 6.15).
        props['realm'] = {'description': '[D] The realm the event is of: always named by a '
                          'further realm\'s events, and by unlock_needed (section 6.15).',
                          **ref('realmName')}
    alternatives = ALTERNATIVES.get(op)
    return {
        '$schema': DRAFT,
        '$id': BASE + f'{op}.json',
        'title': op,
        'description': f'{description} Endpoint: {endpoint}'
                       f'{"".join(", " + a for a in also)}; direction: {direction}; '
                       f'phase {phase}. Unknown members are ignored by the reader '
                       '(protocol.md section 8).',
        'type': 'object',
        'required': ['op', *required],
        'properties': props,
        **({'oneOf': [{'required': a} for a in alternatives]} if alternatives else {}),
        'x-tsm': {'endpoint': endpoint, 'direction': direction, 'phase': phase,
                  **({'alsoOn': also} if also else {})},
    }


def main() -> None:
    SCHEMA_DIR.mkdir(exist_ok=True)
    for old in SCHEMA_DIR.glob('*.json'):
        old.unlink()
    common = {'$schema': DRAFT, '$id': BASE + 'common.json', 'title': 'common',
              'description': 'Definitions shared by the message schemas.', '$defs': COMMON}
    (SCHEMA_DIR / 'common.json').write_text(json.dumps(common, indent=2) + '\n')
    for m in MESSAGES:
        (SCHEMA_DIR / f'{m[0]}.json').write_text(json.dumps(schema_for(*m), indent=2) + '\n')
    print(f'{SCHEMA_DIR}: common.json and {len(MESSAGES)} message schemas')


if __name__ == '__main__':
    main()
