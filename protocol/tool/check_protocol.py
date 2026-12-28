#!/usr/bin/env python3
# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""Checks that protocol.md, the schemas and the vectors agree.

    protocol/tool/check_protocol.py

- every schema is a valid draft 2020-12 schema, and protocol.md names every
  message, every error kind and every malformed reason;
- every message protocol.md's tables name (the requests and answers of the
  client and admin endpoints, the events, the approval link's messages) has a
  schema, and every member its table lists is a property of that schema;
- every frame of frames.json decodes to its JSON and validates against the
  schema its op names, and every message schema has a frame;
- references.json, hmac.json, discovery.json and approval_codes.json are what
  the reference implementation computes, and every vector file gen_vectors.py
  writes is what it writes now;
- signatures.json: the signed bytes and key ids are what the reference
  implementation computes from the objects (the signatures themselves are
  checked by tool/vectors_dart's tests and, independently, by
  tool/vectors_go);
- bundles.json: the bundle key (HKDF-SHA256) and the associated data are
  what the reference implementation computes, every plaintext is a bundle
  of version 1 (the AES-256-GCM sealing is checked by tool/vectors_dart and
  by the Dart client's tests);
- [D] references_realms.json: the realm grammar (4.8) as the reference
  implementation computes it with the feature on and off; invitations.json:
  the links, codes and the redemption's SPAKE2 and key schedule (6.19) as it
  computes them (the ML-KEM-768 part from invitation_kem.json, checked by
  tool/vectors_dart); store.json: every store and owner message (6.17, 6.18)
  valid against its schema, one of each; admission.json: the offline
  admission's proof key, signed bytes and proofs (6.23); backups.json: the
  sealed backup's header, read and refused, and its manifest's binding (6.25);
  workloads.json: the enrollment token, request, policy, group member and
  release statements' signed bytes and proofs, and the KMS-sealed bundle's
  and sealed state's headers (6.27-6.31);
- link_handshake.json: every transport frame's plaintext is its JSON, valid
  against its schema, a message allowed on the approval link from its side,
  within the link's frame limit; every link message has a frame.

Run by hand (needs jsonschema and referencing). Exit 0 when everything holds.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import pathlib
import re
import sys

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

import gen_vectors
import tsm_protocol as tp

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / 'schema'
VECTORS = ROOT / 'vectors'

MALFORMED_REASONS = [
    'empty', 'too_long', 'empty_segment', 'unclosed_qualifiers', 'empty_target', 'bad_binding',
    'bad_dimension', 'duplicate_dimension', 'bad_key', 'bad_store', 'bad_uuid',
    'reserved_prefix', 'reserved_character', 'bad_escape', 'bad_utf8', 'control_character',
]

# [D] The realm grammar's reasons (section 4.8), in references_realms.json.
REALM_REASONS = ['bad_realm', 'duplicate_realm']

LINK_FRAME_LIMIT = 1024 * 1024

# The message tables of protocol.md: their header row, and the columns that
# name messages (None: the events table, whose second column lists the
# members of the event its first column names).
MESSAGE_TABLES = {
    '| Request | Answer | What |': (0, 1),
    '| Event | Members | When |': (0, None),
    '| From | Message | Answer | Meaning |': (1, 2),
}
MESSAGE_SPAN = re.compile(r'`([A-Za-z_][A-Za-z0-9_.]*)( \{[^`]*\})?`')
# Answers whose members depend on the request they answer.
GENERIC_ANSWERS = {'ok', 'error'}


def _top_members(body: str) -> set[str]:
    """The member names of `{a, b?, c[...], d{...}}` at its top level."""
    names, depth, current = [], 0, ''
    for ch in body.strip()[1:-1]:
        if ch in '{[':
            depth += 1
        elif ch in '}]':
            depth -= 1
        elif ch == ',' and depth == 0:
            names.append(current)
            current = ''
        elif depth == 0:
            current += ch
    names.append(current)
    return {re.sub(r'[?\s]', '', n) for n in names if n.strip() not in ('', '...')}


def table_messages(doc: str) -> dict[str, tuple[int, set[str]]]:
    """Every message the tables of protocol.md name, with the line it is first
    named on and the members its table rows list."""
    found: dict[str, tuple[int, set[str]]] = {}
    columns = None
    for number, line in enumerate(doc.splitlines(), 1):
        if line in MESSAGE_TABLES:
            columns = MESSAGE_TABLES[line]
            continue
        if not line.startswith('|'):
            columns = None
        if columns is None or line.startswith('| ---'):
            continue
        cells = [c.strip() for c in line.strip().strip('|').split(' | ')]
        named: list[tuple[str, set[str]]] = []
        if columns[1] is None:
            spans = MESSAGE_SPAN.findall(re.sub(r'\*\*\[[ABCD]\]\*\* ?', '', cells[0]))
            if len(spans) == 1:
                members = set() if cells[1] == '—' else _top_members(
                    '{' + re.sub(r' \([^)]*\)', '', cells[1].replace('`', '')) + '}')
                named.append((spans[0][0], members))
        else:
            for k, column in enumerate(columns):
                cell = re.sub(r'\*\*\[[ABCD]\]\*\* ?', '', cells[column])
                for m in MESSAGE_SPAN.finditer(cell):
                    # A request is any message the cell names; an answer only the
                    # first one, or one written with its members.
                    if k == 0 or m.start() == 0 or m.group(2):
                        named.append((m.group(1), _top_members(m.group(2)) if m.group(2)
                                      else set()))
        for name, members in named:
            line_no, known = found.get(name, (number, set()))
            found[name] = (line_no, known | members)
    return found

failures: list[str] = []


def check(condition: bool, message: str) -> None:
    if not condition:
        failures.append(message)


def load(name: str):
    return json.loads((VECTORS / name).read_text())


def main() -> int:
    doc = (ROOT / 'protocol.md').read_text()

    schemas = {p.stem: json.loads(p.read_text()) for p in SCHEMAS.glob('*.json')}
    registry = Registry().with_resources(
        (s['$id'], Resource.from_contents(s)) for s in schemas.values())
    for name, schema in schemas.items():
        Draft202012Validator.check_schema(schema)
    ops = sorted(n for n in schemas if n != 'common')
    for op in ops:
        # A code span that is the op or starts with it, `op` or `op {members}`.
        named = re.search('`' + re.escape(op) + '[` ]', doc)
        check(named is not None, f'protocol.md does not name the message `{op}`')
    for kind in schemas['common']['$defs']['errorKind']['enum']:
        check(f'`{kind}`' in doc, f'protocol.md does not name the error kind `{kind}`')
    for reason in MALFORMED_REASONS:
        check(f'`{reason}`' in doc, f'protocol.md does not name the malformed reason `{reason}`')

    frames = load('frames.json')
    covered = set()
    for case in frames['frames']:
        data = bytes.fromhex(case['hex'])
        frame_type, payload = tp.decode_frame(data)
        check(frame_type == case['type'], f"{case['name']}: type")
        if frame_type == tp.FRAME_JSON:
            message = json.loads(payload.decode('utf-8'))
            check(message == case['json'], f"{case['name']}: payload is not its json")
            check(payload == tp.json_payload(case['json']), f"{case['name']}: not compact")
            op = message['op']
            covered.add(op)
            if op not in schemas:
                failures.append(f"{case['name']}: no schema for op {op}")
                continue
            validator = Draft202012Validator(schemas[op], registry=registry)
            for error in validator.iter_errors(message):
                failures.append(f"{case['name']}: {error.json_path}: {error.message}")
            limit = tp.MAX_REQUEST_PAYLOAD if schemas[op]['x-tsm']['direction'] in (
                'c2s', 'a2s') else tp.MAX_ANSWER_PAYLOAD
            check(len(payload) <= limit, f"{case['name']}: over its frame limit")
        else:
            check(payload[:8] == case['requestId'].to_bytes(8, 'big'), f"{case['name']}: id")
            check(payload[8:].hex() == case['chunkHex'], f"{case['name']}: chunk")
    # [D] The store's and the owner's messages travel as HTTPS bodies, not
    # frames: store.json carries one of each instead (6.17, 6.18).
    http_endpoints = ('store', 'owner')
    service_ops = [op for op in ops
                   if schemas[op]['x-tsm']['endpoint'] not in ('link', *http_endpoints)]
    for op in service_ops:
        check(op in covered, f'frames.json has no frame for `{op}`')
    for op in covered:
        check(op in schemas and schemas[op]['x-tsm']['endpoint'] not in ('link', *http_endpoints),
              f'frames.json carries the link or HTTPS message `{op}`')

    store = load('store.json')
    store_ops = set()
    for message in store['messages']:
        op = message['op']
        store_ops.add(op)
        if op not in schemas:
            failures.append(f'store.json: no schema for op {op}')
            continue
        check(schemas[op]['x-tsm']['endpoint'] in (*http_endpoints, 'any'),
              f'store.json carries `{op}`, which is no store or owner message')
        validator = Draft202012Validator(schemas[op], registry=registry)
        for error in validator.iter_errors(message):
            failures.append(f'store.json {op}: {error.json_path}: {error.message}')
        check(len(tp.json_payload(message)) <= 1024 * 1024, f'store.json {op}: over 1 MiB')
    for op in ops:
        if schemas[op]['x-tsm']['endpoint'] in http_endpoints:
            check(op in store_ops, f'store.json has no message `{op}`')

    for case in frames['invalid']:
        data = bytes.fromhex(case['hex'])
        length = int.from_bytes(data[:4], 'big')
        if case['outcome'] == 'close' and data[4] in (0, 1) and len(data) == 5:
            limit = tp.MAX_REQUEST_PAYLOAD if case['direction'] == 'to service' else tp.MAX_ANSWER_PAYLOAD
            check(length > limit, f"{case['name']}: not over the limit")

    refs = load('references.json')
    for case in refs['valid']:
        result = tp.parse(case['input'])
        canonical = result.pop('canonical')
        check(result == case['parsed'], f"reference {case['input']!r}: parse result")
        check(canonical == case['canonical'], f"reference {case['input']!r}: canonical")
        check(tp.parse(canonical)['canonical'] == canonical, f'{canonical!r} is not a fixpoint')
    for case in refs['invalid']:
        try:
            tp.parse(case['input'])
            failures.append(f"reference {case['input']!r} parses")
        except tp.Malformed as e:
            check(e.reason == case['reason'], f"reference {case['input']!r}: {e.reason}")
    for case in refs['format']:
        check(tp.format_reference(case['parsed']) == case['formatted'], 'format case')
    seen = {c['reason'] for c in refs['invalid']}
    for reason in MALFORMED_REASONS:
        check(reason in seen, f'references.json has no case for `{reason}`')

    realm_refs = load('references_realms.json')
    for case in realm_refs['valid']:
        result = tp.parse(case['input'], True)
        canonical = result.pop('canonical')
        check(result == case['parsed'], f"realm reference {case['input']!r}: parse result")
        check(canonical == case['canonical'], f"realm reference {case['input']!r}: canonical")
        check(tp.parse(canonical, True)['canonical'] == canonical,
              f'{canonical!r} is not a fixpoint with realms')
    for case in realm_refs['invalid']:
        try:
            tp.parse(case['input'], True)
            failures.append(f"realm reference {case['input']!r} parses")
        except tp.Malformed as e:
            check(e.reason == case['reason'], f"realm reference {case['input']!r}: {e.reason}")
    for case in realm_refs['changed']:
        for realms, key in ((False, 'withoutRealms'), (True, 'withRealms')):
            try:
                outcome = {'canonical': tp.parse(case['input'], realms)['canonical']}
            except tp.Malformed as e:
                outcome = {'reason': e.reason}
            check(outcome == case[key], f"realm reference {case['input']!r}: {key}")
    for case in realm_refs['format']:
        check(tp.format_reference(case['parsed']) == case['formatted'], 'realm format case')
    seen_realm = {c['reason'] for c in realm_refs['invalid']}
    for reason in MALFORMED_REASONS + REALM_REASONS:
        check(reason in seen_realm, f'references_realms.json has no case for `{reason}`')
    for reason in REALM_REASONS:
        check(f'`{reason}`' in doc, f'protocol.md does not name the realm reason `{reason}`')

    invites = load('invitations.json')
    for case in invites['links']:
        check(tp.parse_invitation(case['link']) == case['parsed'],
              f"invitation link {case['link']!r}")
    for case in invites['invalidLinks']:
        try:
            tp.parse_invitation(case['link'])
            failures.append(f"invitation link ({case['why']}) parses")
        except tp.BadInvitation:
            pass
    red = invites['redemption']
    for label in ('tsm-invite-v1', 'tsm-invite-code-v1', 'tsm-invite-channel-v1',
                  'tsm-invite-session-v1', 'tsm-invite-confirm-A', 'tsm-invite-server-v1',
                  'tsm-store-challenge-v1', 'tsm-owner-request-v1', 'tsm-store-sth-v1'):
        check(f'`{label}`' in doc, f'protocol.md does not name the label `{label}`')
    check(red['frames'][0] == {'op': 'hello', 'version': 1}, 'invitations.json: first frame')

    adm = load('admission.json')
    key = tp.admission_key(base64.b64decode(adm['linkSecret']), adm['code'])
    check(key.hex() == adm['proofKey'], 'admission.json: proof key')
    for kind, label in (('request', 'tsm-admission-request-v1'),
                        ('answer', 'tsm-admission-answer-v1')):
        obj = adm[kind]
        check(tp.admission_signed_bytes(label, obj).hex() == adm[f'{kind}SignedBytesHex'],
              f'admission.json: {kind} signed bytes')
        mac = tp.admission_mac(key, label, obj)
        check(mac.hex() == adm[f'{kind}Mac'] and base64.b64decode(obj['mac']) == mac,
              f'admission.json: {kind} proof')
        check(f'`{label}`' in doc, f'protocol.md does not name the label `{label}`')
    wrong = tp.admission_mac(tp.admission_key(base64.b64decode(adm['linkSecret']),
                                              adm['wrongCode']['code']),
                             'tsm-admission-request-v1', adm['request'])
    check(wrong.hex() == adm['wrongCode']['requestMac'] and wrong.hex() != adm['requestMac'],
          'admission.json: the wrong code')
    check(tp.parse_invitation(adm['inviteFile']['link'])['fingerprint'] ==
          adm['inviteFile']['serverKey']['server'], 'admission.json: invite file server')
    validator = Draft202012Validator(
        {'$id': 'https://raw.githubusercontent.com/al-the-bear/tom_secrets_clients/main/protocol/schema/x.json',
         '$ref': 'common.json#/$defs/serverKey'}, registry=registry)
    for error in validator.iter_errors(adm['inviteFile']['serverKey']):
        failures.append(f'admission.json: serverKey: {error.message}')

    bak = load('backups.json')
    parsed = tp.parse_backup_header(bytes.fromhex(bak['headerHex']) + b'age-encryption.org/v1\n')
    check(parsed == bak['parsed'], 'backups.json: the header as read')
    check(bak['manifest']['headerHash'] == parsed['headerHash'], 'backups.json: headerHash')
    for case in bak['invalid']:
        try:
            tp.parse_backup_header(bytes.fromhex(case['hex']))
            failures.append(f"backups.json: the header ({case['why']}) is read")
        except tp.BadBackupHeader:
            pass
    for label in ('tsm-tunnel-v1_NK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256',
                  'tsm-server-key-v1', 'tsm-tunnel-register-v1', 'tsm-admission-v1'):
        check(f'`{label}`' in doc, f'protocol.md does not name `{label}`')

    work = load('workloads.json')
    tok = tp.parse_enroll_token(work['token']['text'])
    check(tok == work['token']['parsed'], 'workloads.json: token')
    tkey = tp.enroll_token_key(tok['secret'])
    check(tkey.hex() == work['token']['proofKey'], 'workloads.json: token proof key')
    req_bytes = tp.document_signed_bytes('tsm-enroll-request-v1', work['request'])
    check(req_bytes.hex() == work['requestSignedBytesHex'], 'workloads.json: request bytes')
    check(hmac.new(tkey, req_bytes, hashlib.sha256).hexdigest() == work['requestTokenMac'],
          'workloads.json: token proof')
    check(tp.enroll_binding(work['request']) == work['requestBinding'],
          'workloads.json: binding')
    for text in work['token']['refused']:
        try:
            tp.parse_enroll_token(text)
            failures.append(f'workloads.json: token {text!r} read')
        except tp.BadEnrollToken:
            pass
    for name, label in (('policy', 'tsm-enroll-policy-v1'),
                        ('groupMembers', 'tsm-groupmembers-v1'),
                        ('release', 'tsm-release-v1'),
                        ('releaseImages', 'tsm-release-v2')):
        check(tp.document_signed_bytes(label, work[name]).hex() ==
              work[f'{name}SignedBytesHex'], f'workloads.json: {name} signed bytes')
        check(f'`{label}`' in doc, f'protocol.md does not name the label `{label}`')
    for name in ('bundle', 'sealedState'):
        got = tp.parse_sealed_header(bytes.fromhex(work[name]['headerHex']) + bytes(48))
        check(got['header'] == work[name]['parsed']['header'] and
              got['aadHex'] == work[name]['parsed']['aadHex'] and
              got['dataKeyId'] == work[name]['parsed']['dataKeyId'],
              f'workloads.json: {name} header')
    for case in work['refusedHeaders']:
        try:
            tp.parse_sealed_header(bytes.fromhex(case['hex']))
            failures.append(f"workloads.json: header ({case['why']}) read")
        except tp.BadSealedHeader:
            pass
    for label in ('tsm-enroll-request-v1', 'tsm-enroll-token-v1', 'tsm-groupkeys-v1'):
        check(f'`{label}`' in doc, f'protocol.md does not name `{label}`')

    for case in load('hmac.json')['cases']:
        key, sn, an = (base64.b64decode(case[k]) for k in ('adminKey', 'serviceNonce', 'adminNonce'))
        start = case['serviceStart']
        check(base64.b64encode(tp.admin_mac('tsm-admin-v1', key, sn, an, start)).decode() ==
              case['mac'], f"hmac {case['name']}: mac")
        check(base64.b64encode(tp.admin_mac('tsm-service-v1', key, sn, an, start)).decode() ==
              case['mac2'], f"hmac {case['name']}: mac2")

    bundles = load('bundles.json')
    bkey, bsn, ban = (base64.b64decode(bundles[k]) for k in ('adminKey', 'serviceNonce', 'adminNonce'))
    check(base64.b64encode(tp.bundle_key(bkey, bsn, ban)).decode() == bundles['bundleKey'],
          'bundles.json: bundleKey')
    for case in bundles['cases']:
        check(base64.b64encode(tp.bundle_aad(case['vault'], bundles['serviceStart'])).decode()
              == case['aad'], f"bundle {case['name']}: aad")
        plain = json.loads(case['plaintext'])
        check(plain.get('v') == 1 and len(base64.b64decode(plain['compositeKey'])) == 32
              and set(plain) <= {'v', 'compositeKey', 'outerKey'},
              f"bundle {case['name']}: plaintext")
        check(len(base64.b64decode(case['bundle']['nonce'])) == 12, f"bundle {case['name']}: nonce")
    check(len(bundles['rejected']) >= 4, 'bundles.json: rejected cases')

    disc = load('discovery.json')
    for case in disc['cases']:
        check(tp.discover(case['os'], case['env'], case['uid'], case.get('runUser'))
              == case['expect'],
              f"discovery {case['os']} {case['env']}")

    codes = load('approval_codes.json')
    for case in codes['codes']:
        check(tp.request_digest(case['identity'], case['refs']).hex() == case['requestDigestHex'],
              f"approval code {case['name']}: request digest")
        check(tp.approval_code(case['host'], case['approvalId'], case['identity'], case['refs'])
              == case['code'], f"approval code {case['name']}: code")
        check(re.fullmatch('[A-Z2-7]{10}', case['code']) is not None, 'code alphabet')
    for case in codes['tokens']:
        token = tp.code_token(base64.b64decode(case['tokenKey']), case['host'], case['code'],
                              case['decision'])
        check(token == case['token'], f"token {case['code']} {case['decision']}")
        check(re.fullmatch('[A-Z2-7]{26}', token) is not None, 'token alphabet')
    red = codes['redeem']
    for case in red['cases']:
        found = tp.redeem(case['token'], red['waiting'],
                          [base64.b64decode(k) for k in red['tokenKeys']], red['host'])
        check((list(found) if found else None) == case['outcome'], f"redeem {case['name']}")

    sig = load('signatures.json')
    keys = sig['keys']
    for name, k in keys.items():
        check(tp.key_id(base64.b64decode(k['ed25519Public']), base64.b64decode(k['mlDsa65Public']))
              == k['keyId'], f'signatures.json key {name}: keyId')
    defs = schemas['common']['$defs']
    object_def = {'tsm-grant-v1': 'grant', 'tsm-revoke-v1': 'revocation',
                  'tsm-approval-v1': 'approvalRecord', 'tsm-keychange-v1': 'keyChange'}
    for case in sig['accepted']:
        obj = case['object']
        check(tp.signed_bytes(case['label'], obj, case.get('realm')).hex()
              == case['signedBytesHex'],
              f"signatures.json {case['name']}: signed bytes")
        validator = Draft202012Validator(
            {'$id': 'https://raw.githubusercontent.com/al-the-bear/tom_secrets_clients/main/protocol/schema/x.json',
             '$ref': f"common.json#/$defs/{object_def[case['label']]}"}, registry=registry)
        for error in validator.iter_errors(obj):
            failures.append(f"signatures.json {case['name']}: {error.json_path}: {error.message}")
        algs = {(s['keyId'], s['alg']) for s in obj['signatures']}
        check(all((kid, a) in algs for kid in {s['keyId'] for s in obj['signatures']}
                  for a in ('ed25519', 'ml-dsa-65')),
              f"signatures.json {case['name']}: a key without both signatures")
    # Realms (section 6.15): every realm case names a uid of `realms`; the
    # same object read in another realm is rejected.
    for case in sig['accepted'] + sig['rejected']:
        if 'realm' in case:
            check(case['realm'] in sig.get('realms', []) and tp.REALM_UID.match(case['realm']),
                  f"signatures.json {case['name']}: realm is no listed uid")
    check(any('realm' in c for c in sig['accepted']) and
          any('realm' in c for c in sig['rejected']),
          'signatures.json: no realm cases')
    record = next(c['object'] for c in sig['accepted'] if c['label'] == 'tsm-approval-v1')
    check(record['code'] == codes['codes'][0]['code'] and record['host'] == codes['codes'][0]['host'],
          'the approval record is not for the code of approval_codes.json')
    check(next(c['object'] for c in sig['accepted'] if c['name'] == 'grant') ==
          next(f['json'] for f in frames['frames'] if f['json'].get('op') == 'grantList')['grants'][0],
          'the grant of frames.json is not the signed grant')

    link = load('link_handshake.json')
    check(link['protocolName'] == 'tsm-link-v1_KK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256',
          'link protocol name')
    check(f"`{link['protocolName']}`" in doc, 'protocol.md does not name the link protocol name')
    check(len(bytes.fromhex(link['message1Hex'])) == 32 + 1184 + 1088 +
          len(link['payload1Text'].encode()) + 16, 'message 1 length')
    check(len(bytes.fromhex(link['message2Hex'])) == 32 + 1088 + 1088 +
          len(link['payload2Text'].encode()) + 16, 'message 2 length')
    link_ops = set()
    counters = {'approver': 0, 'host': 0}
    for i, f in enumerate(link['transport']):
        message = json.loads(f['plaintext'])
        check(message == f['json'], f'link frame {i}: plaintext is not its json')
        check(f['n'] == counters[f['from']], f'link frame {i}: counter')
        counters[f['from']] += 1
        cipher = bytes.fromhex(f['ciphertextHex'])
        check(len(cipher) == len(f['plaintext'].encode()) + 16, f'link frame {i}: length')
        check(bytes.fromhex(f['frameHex']) == len(cipher).to_bytes(4, 'big') + cipher,
              f'link frame {i}: frame')
        check(len(cipher) <= LINK_FRAME_LIMIT, f'link frame {i}: over the link frame limit')
        op = message['op']
        link_ops.add(op)
        if op not in schemas:
            failures.append(f'link frame {i}: no schema for op {op}')
            continue
        meta = schemas[op]['x-tsm']
        on_link = meta['endpoint'] == 'link' or 'link' in meta.get('alsoOn', []) or \
            meta['endpoint'] == 'any'
        if meta['endpoint'] == 'link':
            sides = {'a2h': {'approver'}, 'h2a': {'host'}, 'both': {'approver', 'host'}}
            allowed = f['from'] in sides[meta['direction']]
        else:
            allowed = (meta['direction'] in ('a2s', 'c2s')) == (f['from'] == 'approver')
        check(on_link and allowed, f'link frame {i}: `{op}` is not sent on the link by the '
              f"{f['from']}")
        validator = Draft202012Validator(schemas[op], registry=registry)
        for error in validator.iter_errors(message):
            failures.append(f'link frame {i}: {error.json_path}: {error.message}')
    check(link['transport'][0]['json'] == {'op': 'ready'} and
          link['transport'][0]['from'] == 'approver', 'the first link frame is not ready')
    for op in ops:
        meta = schemas[op]['x-tsm']
        if meta['endpoint'] == 'link' or 'link' in meta.get('alsoOn', []):
            check(op in link_ops, f'link_handshake.json has no frame for `{op}`')

    regenerated = {
        'frames.json': gen_vectors.frames(), 'references.json': gen_vectors.references(),
        'hmac.json': gen_vectors.hmac_vectors(), 'discovery.json': gen_vectors.discovery(),
        'approval_codes.json': gen_vectors.approval_codes(),
        'references_realms.json': gen_vectors.references_realms(),
        'invitations.json': gen_vectors.invitations(),
        'store.json': gen_vectors.store_vectors(),
        'admission.json': gen_vectors.admission(), 'backups.json': gen_vectors.backups(),
        'workloads.json': gen_vectors.workloads(),
    }
    for name, data in regenerated.items():
        check(load(name) == json.loads(json.dumps(data)),
              f'{name} is not what gen_vectors.py writes now')

    for name, (line_no, members) in sorted(table_messages(doc).items()):
        if name not in schemas:
            failures.append(f'protocol.md line {line_no}: `{name}` has no schema')
            continue
        if name in GENERIC_ANSWERS:
            continue
        missing = members - set(schemas[name].get('properties', {})) - {'op'}
        check(not missing, f'protocol.md line {line_no}: `{name}` lists members its schema '
              f'does not have: {", ".join(sorted(missing))}')

    claimed = re.findall(r'(\d+) message schemas', doc)
    check(str(len(ops)) in claimed, f'protocol.md does not state {len(ops)} message schemas')

    for f in failures:
        print('FAIL', f)
    print(f'{len(ops)} messages, {len(frames["frames"])} frames, {len(refs["valid"])} valid and '
          f'{len(refs["invalid"])} invalid references, {len(disc["cases"])} discovery cases, '
          f'{len(codes["codes"])} approval codes, {len(codes["tokens"])} tokens, '
          f'{len(sig["accepted"]) + len(sig["rejected"])} signature cases, '
          f'{len(link["transport"])} link frames: '
          f'{"OK" if not failures else f"{len(failures)} failure(s)"}')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
