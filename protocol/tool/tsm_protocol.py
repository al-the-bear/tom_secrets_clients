# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""Reference implementation of the parts of protocol.md that can be computed:
the reference grammar (parse and format), framing, the admin challenge, the
runtime-directory discovery, and of section 9 the signed bytes, approver key
ids, the approval code and the approval-code token (the signatures and the
approval link need ML-DSA and ML-KEM and are computed by tool/vectors_dart,
checked independently by tool/vectors_go).

It writes the test vectors (gen_vectors.py) and re-checks them
(check_protocol.py). It is not a client library: it exists so that the
document, the vectors and the libraries have one definition to agree with.
Standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import pathlib
import re

# --------------------------------------------------------------------------
# References (protocol.md section 4)
# --------------------------------------------------------------------------

MAX_REFERENCE_BYTES = 1024
RESERVED = frozenset('/#[],:%')
NAME = re.compile(r'[a-z][a-z0-9_-]*\Z')
STORE = re.compile(r'[a-z0-9][a-z0-9_-]*\Z')
UUID = re.compile(r'~[0-9A-Fa-f]{32}\Z')
DEFAULT_FIELD = 'Password'


class Malformed(Exception):
    """A reference that does not parse; `reason` is a code of section 4.6."""

    def __init__(self, reason: str, detail: str = ''):
        super().__init__(f'{reason}: {detail}' if detail else reason)
        self.reason = reason


def _is_control(ch: str) -> bool:
    return ord(ch) < 0x20 or ord(ch) == 0x7F


def decode_segment(raw: str) -> str:
    """The text of one escaped segment (a group, title, field or value)."""
    if raw == '':
        raise Malformed('empty_segment')
    out = bytearray()
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == '%':
            pair = raw[i + 1:i + 3]
            if len(pair) != 2 or not all(c in '0123456789abcdefABCDEF' for c in pair):
                raise Malformed('bad_escape', raw[i:i + 3])
            out.append(int(pair, 16))
            i += 3
            continue
        if ch in RESERVED:
            raise Malformed('reserved_character', ch)
        if _is_control(ch):
            raise Malformed('control_character', f'U+{ord(ch):04X}')
        out.extend(ch.encode('utf-8'))
        i += 1
    try:
        return out.decode('utf-8', errors='strict')
    except UnicodeDecodeError as e:
        raise Malformed('bad_utf8', str(e)) from None


def encode_segment(text: str, *, path_segment: bool = False) -> str:
    """The canonical escaped form of one segment: the reserved characters and
    the control characters percent-encoded (upper-case hex, per UTF-8 byte),
    and in a path segment a leading `@` or `~` as well."""
    if text == '':
        raise ValueError('a segment is never empty')
    out = []
    for index, ch in enumerate(text):
        if ch in RESERVED or _is_control(ch) or (
                path_segment and index == 0 and ch in '@~'):
            out.append(''.join(f'%{b:02X}' for b in ch.encode('utf-8')))
        else:
            out.append(ch)
    return ''.join(out)


def parse(reference: str, realms: bool = False) -> dict:
    """The parse result of `reference`, or Malformed.

    {qualifiers: [{dimension, value}] (in the order written),
     target: {kind: key, key} | {kind: path, store, segments}
             | {kind: uuid, store, uuid},
     field (the effective field), fieldGiven, canonical}

    With `realms` (the feature of 4.8) the result also has `realm` (the local
    name, or None) and `realmGiven`, and the realm prefix and the `realm:`
    binding are read.
    """
    if len(reference.encode('utf-8')) > MAX_REFERENCE_BYTES:
        raise Malformed('too_long')
    if reference == '':
        raise Malformed('empty')
    rest = reference
    qualifiers = []
    realm = None
    if realms:
        colon = rest.find(':')
        if colon >= 0 and not any(c in rest[:colon] for c in '[/#'):
            realm = _realm_name(rest[:colon])
            rest = rest[colon + 1:]
    realm_given = realm is not None
    if rest.startswith('['):
        end = rest.find(']')
        if end < 0:
            raise Malformed('unclosed_qualifiers')
        body, rest = rest[1:end], rest[end + 1:]
        if body == '':
            raise Malformed('empty_segment', '[]')
        seen = set()
        for binding in body.split(','):
            parts = binding.split(':')
            if len(parts) != 2:
                raise Malformed('bad_binding', binding)
            name, value = parts
            if realms and name == 'realm':
                if realm_given:
                    raise Malformed('duplicate_realm', value)
                realm = _realm_name(decode_segment(value))
                realm_given = True
                continue
            if not NAME.match(name):
                raise Malformed('bad_dimension', name)
            if name in seen:
                raise Malformed('duplicate_dimension', name)
            seen.add(name)
            qualifiers.append({'dimension': name, 'value': decode_segment(value)})
    if rest.count('#') > 1:
        raise Malformed('reserved_character', '#')
    target_text, _, field_text = rest.partition('#')
    field_given = '#' in rest
    if target_text == '':
        raise Malformed('empty_target')
    if field_given:
        field = decode_segment(field_text)
    else:
        field = DEFAULT_FIELD
    if '/' not in target_text:
        names = target_text.split('.')
        if not all(NAME.match(n) for n in names):
            raise Malformed('bad_key', target_text)
        target = {'kind': 'key', 'key': target_text}
    else:
        parts = target_text.split('/')
        store = parts[0]
        if not STORE.match(store):
            raise Malformed('bad_store', store)
        segments_raw = parts[1:]
        if len(segments_raw) == 1 and segments_raw[0].startswith('~'):
            if not UUID.match(segments_raw[0]):
                raise Malformed('bad_uuid', segments_raw[0])
            target = {'kind': 'uuid', 'store': store,
                      'uuid': segments_raw[0][1:].lower()}
        else:
            segments = []
            for raw in segments_raw:
                if raw == '':
                    raise Malformed('empty_segment')
                if raw[0] in '@~':
                    raise Malformed('reserved_prefix', raw[0])
                segments.append(decode_segment(raw))
            target = {'kind': 'path', 'store': store, 'segments': segments}
    result = {
        'qualifiers': qualifiers,
        'target': target,
        'field': field,
        'fieldGiven': field_given,
    }
    if realms:
        result['realm'] = realm
        result['realmGiven'] = realm_given
    result['canonical'] = format_reference(result)
    return result


REALM_MAX_BYTES = 64


def _realm_name(text: str) -> str:
    """A realm's local name (4.8), or Malformed `bad_realm`."""
    if not NAME.match(text) or len(text.encode('utf-8')) > REALM_MAX_BYTES:
        raise Malformed('bad_realm', text)
    return text


def format_reference(parsed: dict) -> str:
    """The canonical text of a parsed reference: bindings sorted by dimension
    name, every segment in its canonical escaping, the uuid in lower case, and
    the field omitted when it is `Password`."""
    out = []
    if parsed.get('realm') is not None:
        out.append(_realm_name(parsed['realm']) + ':')
    qualifiers = sorted(parsed['qualifiers'], key=lambda q: q['dimension'])
    if qualifiers:
        names = [q['dimension'] for q in qualifiers]
        if len(set(names)) != len(names):
            raise ValueError('a dimension is bound once')
        out.append('[' + ','.join(
            f"{q['dimension']}:{encode_segment(q['value'])}" for q in qualifiers) + ']')
    target = parsed['target']
    if target['kind'] == 'key':
        out.append(target['key'])
    elif target['kind'] == 'uuid':
        out.append(f"{target['store']}/~{target['uuid'].lower()}")
    else:
        out.append(target['store'] + '/' + '/'.join(
            encode_segment(s, path_segment=True) for s in target['segments']))
    field = parsed.get('field', DEFAULT_FIELD)
    if field != DEFAULT_FIELD:
        out.append('#' + encode_segment(field))
    return ''.join(out)


# --------------------------------------------------------------------------
# Framing (protocol.md section 2)
# --------------------------------------------------------------------------

FRAME_JSON = 0
FRAME_BINARY = 1
MAX_REQUEST_PAYLOAD = 64 * 1024
MAX_ANSWER_PAYLOAD = 1024 * 1024


def json_payload(message: dict) -> bytes:
    """The compact UTF-8 JSON the vectors use (any valid JSON is accepted)."""
    return json.dumps(message, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def encode_frame(frame_type: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(4, 'big') + bytes([frame_type]) + payload


def decode_frame(data: bytes) -> tuple[int, bytes]:
    if len(data) < 5:
        raise ValueError('short frame')
    length = int.from_bytes(data[:4], 'big')
    if len(data) != 5 + length:
        raise ValueError(f'length {length} but {len(data) - 5} payload bytes')
    return data[4], data[5:]


def binary_chunk(request_id: int, chunk: bytes) -> bytes:
    """The payload of a binary frame: the request id, 8 bytes big-endian, then
    the chunk."""
    return request_id.to_bytes(8, 'big') + chunk


# --------------------------------------------------------------------------
# The admin challenge (protocol.md section 6.1)
# --------------------------------------------------------------------------

def admin_mac(label: str, admin_key: bytes, service_nonce: bytes,
              admin_nonce: bytes, service_start: int) -> bytes:
    """HMAC-SHA256(adminKey, label || serviceNonce || adminNonce ||
    serviceStart as 8 bytes big-endian)."""
    if len(admin_key) != 32 or len(service_nonce) != 32 or len(admin_nonce) != 32:
        raise ValueError('the key and both nonces are 32 bytes')
    message = (label.encode('ascii') + service_nonce + admin_nonce +
               service_start.to_bytes(8, 'big'))
    return hmac.new(admin_key, message, hashlib.sha256).digest()


def bundle_key(admin_key: bytes, service_nonce: bytes, admin_nonce: bytes) -> bytes:
    """The OS unlock's bundle key (section 6.4): HKDF-SHA256(ikm = adminKey,
    salt = serviceNonce || adminNonce, info = "tsm-bundle-v1"), 32 bytes."""
    prk = hmac.new(service_nonce + admin_nonce, admin_key, hashlib.sha256).digest()
    return hmac.new(prk, b'tsm-bundle-v1\x01', hashlib.sha256).digest()


def bundle_aad(vault: str, service_start: int) -> bytes:
    """A sealed bundle's associated data: the vault's name in UTF-8 and
    serviceStart as 8 bytes big-endian."""
    return vault.encode('utf-8') + service_start.to_bytes(8, 'big')


# --------------------------------------------------------------------------
# Signed objects and approval codes (protocol.md section 9)
# --------------------------------------------------------------------------

def lp(data: bytes) -> bytes:
    """The length as 4 bytes big-endian, then the bytes."""
    return len(data).to_bytes(4, 'big') + data


def lps(text: str) -> bytes:
    return lp(text.encode('utf-8'))


SIGNED_FIELDS = {
    'tsm-grant-v1': ['id', 'host', 'subject', 'secret', 'decision', 'created', 'pin', 'approver'],
    'tsm-revoke-v1': ['host', 'grantId', 'revoked', 'approver'],
    'tsm-approval-v1': ['host', 'code', 'decision', 'approver', 'created'],
    'tsm-keychange-v1': ['device', 'oldKeyId', 'newKeyId', 'newEd25519', 'newMlDsa65', 'time'],
}


def pin_text(pin) -> str:
    """`hash`, `off`, `relaxed:<relaxedUntil>`, or empty when absent."""
    if pin is None:
        return ''
    if isinstance(pin, str):
        return pin
    return 'relaxed:' + pin['relaxedUntil']


REALM_UID = re.compile(r'^[a-z2-7]{26}$')


def signed_bytes(label: str, obj: dict, realm: str | None = None) -> bytes:
    """lp(label) || lp(member) for each signed member; absent is empty. In
    a realm with a uid (section 6.15) lps("tsm-realm:" + uid) follows
    lp(label)."""
    out = lps(label)
    if realm is not None:
        if not REALM_UID.match(realm):
            raise ValueError(f'no realm uid: {realm}')
        out += lps('tsm-realm:' + realm)
    for name in SIGNED_FIELDS[label]:
        out += lps(pin_text(obj.get(name)) if name == 'pin' else obj.get(name, ''))
    return out


def key_id(ed25519_public: bytes, ml_dsa_public: bytes) -> str:
    digest = hashlib.sha256(lps('tsm-approver-key-v1') + lp(ed25519_public) +
                            lp(ml_dsa_public)).digest()
    return digest[:16].hex()


def base32(data: bytes) -> str:
    """RFC 4648 base32, upper case, without padding."""
    return base64.b32encode(data).decode('ascii').rstrip('=')


def request_digest(identity: dict, refs: list[str]) -> bytes:
    """SHA-256 over what the waiting request is: the identity's kind, exe,
    interpreter, script, cwd, uid and arguments, and its references in
    canonical form."""
    data = lps('tsm-approval-request-v1')
    for name in ('kind', 'exe', 'interpreter', 'script', 'cwd'):
        data += lps(identity.get(name, ''))
    data += lps(str(identity['uid']))
    data += len(identity['args']).to_bytes(4, 'big')
    for arg in identity['args']:
        data += lps(arg)
    data += len(refs).to_bytes(4, 'big')
    for ref in refs:
        data += lps(parse(ref)['canonical'])
    return hashlib.sha256(data).digest()


def approval_code(host: str, approval_id: str, identity: dict, refs: list[str]) -> str:
    """The first ten base32 characters of SHA-256(lp("tsm-approval-code-v1")
    || lp(host) || lp(approvalId) || requestDigest)."""
    digest = hashlib.sha256(lps('tsm-approval-code-v1') + lps(host) + lps(approval_id) +
                            request_digest(identity, refs)).digest()
    return base32(digest)[:10]


DECISIONS = ('once', 'always', 'folder', 'never')


def code_token(token_key: bytes, host: str, code: str, decision: str) -> str:
    """26 base32 characters: the first 16 bytes of HMAC-SHA256(approvalTokenKey,
    lp("tsm-code-token-v1") || lp(host) || lp(code) || lp(decision))."""
    if len(token_key) != 32 or decision not in DECISIONS:
        raise ValueError('a 32-byte key and a known decision')
    tag = hmac.new(token_key, lps('tsm-code-token-v1') + lps(host) + lps(code) + lps(decision),
                   hashlib.sha256).digest()[:16]
    return base32(tag)


def redeem(token: str, waiting: dict[str, str], token_keys: list[bytes], host: str):
    """What a service does with `approval.redeem`: `waiting` maps each code of a
    waiting request to its approval id. Returns (approvalId, decision) for the
    request the token answers, or None. Every candidate is compared in
    constant time. The token is read in any case and without spaces."""
    token = token.replace(' ', '').upper()
    if not re.fullmatch('[A-Z2-7]{26}', token):
        return None
    found = None
    for code, approval_id in waiting.items():
        for key in token_keys:
            for decision in DECISIONS:
                if hmac.compare_digest(code_token(key, host, code, decision), token):
                    found = (approval_id, decision)
    return found


# --------------------------------------------------------------------------
# Finding the service (protocol.md section 3)
# --------------------------------------------------------------------------

def _strip(path: str, sep: str) -> str:
    stripped = path.rstrip('/\\' if sep == '\\' else '/')
    return stripped or path


def _own_run_user(facts: dict | None, uid: int | None) -> bool:
    """Whether /run/user/<uid> is a directory of the user's own, closed to
    everyone else: facts {owner, mode (an octal string), type}, None when it
    is missing."""
    return (facts is not None and uid is not None
            and facts.get('type') == 'directory'
            and facts.get('owner') == uid
            and int(str(facts.get('mode')), 8) & 0o077 == 0)


def runtime_candidates(os_name: str, env: dict, uid: int | None = None,
                       run_user: dict | None = None) -> list:
    """The candidate runtime directories, in order (section 3.1): a service
    binds in the first; a client takes the first holding its endpoint, else
    the first. [run_user] the facts of /run/user/<uid> (Linux)."""
    sep = '\\' if os_name == 'windows' else '/'
    override = env.get('TSM_RUNTIME_DIR', '')
    if override:
        out = [_strip(e, sep) for e in override.split(';' if os_name == 'windows' else ':') if e]
    elif os_name == 'windows':
        local = env.get('LOCALAPPDATA', '')
        profile = env.get('USERPROFILE', '')
        if local:
            base = _strip(local, '\\')
        elif profile:
            base = _strip(profile, '\\') + '\\AppData\\Local'
        else:
            return []
        out = [base + '\\TomSecretsManager\\run']
    elif os_name in ('linux', 'macos'):
        var = 'XDG_RUNTIME_DIR' if os_name == 'linux' else 'TMPDIR'
        value = env.get(var, '')
        out = [_strip(value, '/') + '/tsm'] if value.startswith('/') else []
        if os_name == 'linux' and _own_run_user(run_user, uid):
            out.append(f'/run/user/{uid}/tsm')
        out.append(f'/tmp/tsm-{uid}')
    else:
        raise ValueError(os_name)
    seen = []
    for d in out:
        if d not in seen:
            seen.append(d)
    return seen


def discover(os_name: str, env: dict, uid: int | None = None,
             run_user: dict | None = None) -> dict:
    """Where a service binds (the first candidate) and its endpoints, with
    every candidate, or {notRunning: reason}."""
    candidates = runtime_candidates(os_name, env, uid, run_user)
    if not candidates:
        return {'notRunning': 'no_runtime_directory'}
    directory = candidates[0]
    if os_name == 'windows':
        return {
            'directory': directory,
            'candidates': candidates,
            'client': {'portFile': directory + '\\client.port',
                       'tokenFile': directory + '\\client.token'},
            'admin': {'portFile': directory + '\\admin.port'},
        }
    return {
        'directory': directory,
        'candidates': candidates,
        'client': {'socket': directory + '/client.sock'},
        'admin': {'socket': directory + '/admin.sock'},
    }


def read_port_file(text: str) -> int:
    """A port file: decimal digits, 1 to 65535, optionally one trailing
    newline (LF or CRLF)."""
    body = text[:-2] if text.endswith('\r\n') else text[:-1] if text.endswith('\n') else text
    if not re.fullmatch(r'[1-9][0-9]{0,4}', body) or int(body) > 65535:
        raise ValueError(f'not a port file: {text!r}')
    return int(body)


# --------------------------------------------------------------------------
# Invitations (protocol.md section 6.19): the link, the code, and the
# redemption's SPAKE2 (RFC 9382, P256-SHA256-HKDF-HMAC) and key schedule.
# The ML-KEM-768 exchange is tool/vectors_dart's (invitation_kem.json).
# --------------------------------------------------------------------------

_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
_N_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
_G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
      0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def _decompress(data: bytes):
    x = int.from_bytes(data[1:], 'big')
    y = pow((x ** 3 - 3 * x + _B) % _P, (_P + 1) // 4, _P)
    if y % 2 != data[0] % 2:
        y = _P - y
    return x, y


_M = _decompress(bytes.fromhex(
    '02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f'))
_NP = _decompress(bytes.fromhex(
    '03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49'))


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % _P == 0:
            return None
        lam = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, _P) % _P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, _P) % _P
    x = (lam * lam - a[0] - b[0]) % _P
    return x, (lam * (a[0] - x) - a[1]) % _P


def _mul(k: int, point):
    out = None
    for bit in bin(k)[2:]:
        out = _add(out, out)
        if bit == '1':
            out = _add(out, point)
    return out


def _neg(point):
    return point[0], (-point[1]) % _P


def _encode(point) -> bytes:
    return b'\x04' + point[0].to_bytes(32, 'big') + point[1].to_bytes(32, 'big')


def _decode(data: bytes):
    if len(data) != 65 or data[0] != 4:
        raise ValueError('not an uncompressed point')
    x, y = int.from_bytes(data[1:33], 'big'), int.from_bytes(data[33:], 'big')
    if x >= _P or y >= _P or (y * y - (x ** 3 - 3 * x + _B)) % _P:
        raise ValueError('not a point of P-256')
    return x, y


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA-256 (RFC 5869); an empty salt is 32 zero bytes."""
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    out, block = b'', b''
    for i in range((length + 31) // 32):
        block = hmac.new(prk, block + info + bytes([i + 1]), hashlib.sha256).digest()
        out += block
    return out[:length]


def _len8(data: bytes) -> bytes:
    return len(data).to_bytes(8, 'little') + data


def spake2(w: int, scalar: int, side: str, a: bytes, b: bytes, aad: bytes,
           peer: bytes | None = None) -> dict:
    """One side of SPAKE2 (`side` 'A' uses M, 'B' uses N): its message and,
    with the peer's message, Ke, TT and both confirmation MACs."""
    own = _add(_mul(w, _M if side == 'A' else _NP), _mul(scalar, _G))
    out = {'message': _encode(own)}
    if peer is None:
        return out
    point = _decode(peer)
    k = _mul(scalar, _add(point, _neg(_mul(w, _NP if side == 'A' else _M))))
    if k is None:
        raise ValueError('SPAKE2 gave the identity')
    pa, pb = (out['message'], peer) if side == 'A' else (peer, out['message'])
    tt = (_len8(a) + _len8(b) + _len8(pa) + _len8(pb) + _len8(_encode(k)) +
          _len8(w.to_bytes(32, 'big')))
    digest = hashlib.sha256(tt).digest()
    kc = hkdf(digest[16:], b'', b'ConfirmationKeys' + aad, 32)
    out.update(tt=tt, ke=digest[:16],
               confirmA=hmac.new(kc[:16], tt, hashlib.sha256).digest(),
               confirmB=hmac.new(kc[16:], tt, hashlib.sha256).digest())
    return out


INVITE_AAD = b'tsm-invite-v1'
INVITE_DEVICE = b'tsm-invite-device'


def invite_server_identity(invitation: str) -> bytes:
    return b'tsm-invite-server\n' + invitation.encode('ascii')


def invite_w(link_secret: bytes, code: str) -> int:
    """SPAKE2's password scalar of a redemption (6.19 step 2)."""
    return int.from_bytes(hkdf(link_secret + normal_code(code).encode('utf-8'),
                               b'tsm-invite-code-v1', b'', 40), 'big') % _N_ORDER


def invite_keys(ke: bytes, tt: bytes, encapsulation_key: bytes, ciphertext: bytes,
                shared_secret: bytes) -> dict:
    """The channel key, the session key and the session confirmations
    (6.19 step 4)."""
    th = hashlib.sha256(tt + encapsulation_key + ciphertext).digest()
    session = hkdf(ke + shared_secret, th, b'tsm-invite-session-v1', 32)
    return {'channelKey': hkdf(ke, b'', b'tsm-invite-channel-v1', 32),
            'transcriptHash': th, 'sessionKey': session,
            'sessionConfirmA': hmac.new(session, b'tsm-invite-confirm-A' + th,
                                        hashlib.sha256).digest(),
            'sessionConfirmB': hmac.new(session, b'tsm-invite-confirm-B' + th,
                                        hashlib.sha256).digest()}


_WORDS_FILE = pathlib.Path(__file__).resolve().parent.parent / 'vectors' / 'identity_words.json'
_INVITE_ID = re.compile(r'[a-z2-7]{16}\Z')
_FINGERPRINT = re.compile(r'[0-9a-f]{64}\Z')
_SECRET = re.compile(r'[A-Za-z0-9_-]{22}\Z')
_HOST = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*'
                   r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')


class BadInvitation(ValueError):
    """A link or code that is no invitation's (`malformed`, `invitation`)."""


def identity_words() -> list:
    return json.loads(_WORDS_FILE.read_text())['words']


def normal_code(code: str) -> str:
    """The code in its normal form: 8 digits, or 4 words joined by `-`."""
    parts = [p for p in re.split(r'[\s-]+', code.strip().lower()) if p]
    joined = ''.join(parts)
    if re.fullmatch(r'[0-9]{8}', joined):
        return joined
    words = identity_words()
    if len(parts) == 4 and all(p in words for p in parts):
        return '-'.join(parts)
    raise BadInvitation('code')


def parse_invitation(link: str) -> dict:
    """{via, address, invitation, fingerprint, secret} of an invitation link.

    `via` is `direct` (`tsm-invite:https://`, R1, R2), `tunnel`
    (`tsm-invite:tunnel+https://<relay>`, R3: the address is the relay's)
    or `e2e` (`tsm-invite:e2e+https://<host>`, R4)."""
    for via, scheme in (('direct', 'https://'), ('tunnel', 'tunnel+https://'),
                        ('e2e', 'e2e+https://')):
        if link.startswith('tsm-invite:' + scheme):
            break
    else:
        raise BadInvitation('scheme')
    rest = link[len('tsm-invite:' + scheme):]
    rest, hash_sign, secret = rest.partition('#')
    rest, question, query = rest.partition('?')
    host_port, slash, invitation = rest.partition('/')
    if not (hash_sign and question and slash):
        raise BadInvitation('parts')
    host, colon, port = host_port.partition(':')
    if not _HOST.match(host):
        raise BadInvitation('host')
    if colon and (not re.fullmatch(r'[1-9][0-9]{0,4}', port) or int(port) > 65535
                  or port == '443'):
        raise BadInvitation('port')
    if not _INVITE_ID.match(invitation):
        raise BadInvitation('invitation')
    if not query.startswith('k=') or not _FINGERPRINT.match(query[2:]):
        raise BadInvitation('fingerprint')
    if not _SECRET.match(secret) or base64.urlsafe_b64encode(
            base64.urlsafe_b64decode(secret + '==')).decode().rstrip('=') != secret:
        raise BadInvitation('secret')
    return {'via': via, 'address': 'https://' + host_port, 'invitation': invitation,
            'fingerprint': query[2:], 'secret': secret}


# --------------------------------------------------------------------------
# Offline admission (protocol.md 6.23, R5) and sealed backups (6.25).
# The age layer around both is age v1 (6.6); these are its plaintexts.
# --------------------------------------------------------------------------

ADMISSION_FIELDS = {
    'tsm-admission-request-v1': ['invitation', 'server', 'device', 'platform',
                                 'approverEd25519', 'approverMlDsa65', 'slotKey',
                                 'create', 'created', 'nonce'],
    'tsm-admission-answer-v1': ['invitation', 'server', 'device', 'client', 'clientName',
                                'realm', 'locator', 'reach', 'admins', 'created'],
}


def admission_key(link_secret: bytes, code: str) -> bytes:
    """The proof key K of an admission file: HKDF-SHA-256 over the link
    secret and the code's normal form, salt `tsm-admission-v1`."""
    return hkdf(link_secret + normal_code(code).encode('utf-8'), b'tsm-admission-v1', b'', 32)


def _admission_member(obj: dict, name: str) -> str:
    if name == 'approverEd25519':
        return obj['approverKey']['ed25519']
    if name == 'approverMlDsa65':
        return obj['approverKey']['mlDsa65']
    value = obj.get(name)
    if value is None:
        return ''
    if isinstance(value, (dict, list)):
        return canonical_json(value)
    if isinstance(value, bool):
        return 'true' if value else 'false'
    return str(value)


def admission_signed_bytes(label: str, obj: dict) -> bytes:
    """lps(label) || lps(member) for each member of the label, in order;
    a member that is an object or array is its canonical JSON."""
    out = lps(label)
    for name in ADMISSION_FIELDS[label]:
        out += lps(_admission_member(obj, name))
    return out


def admission_mac(key: bytes, label: str, obj: dict) -> bytes:
    return hmac.new(key, admission_signed_bytes(label, obj), hashlib.sha256).digest()


def canonical_json(value) -> str:
    """JSON with object members sorted by name, no whitespace, UTF-8 as is."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


class BadBackupHeader(ValueError):
    """A first line that is no sealed backup's header."""


_BACKUP_ID = re.compile(r'[A-Za-z0-9_-]{22}\Z')
_TIMESTAMP = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z')
BACKUP_HEADER_MAX = 1024


def backup_header(created: str, backup_id: str) -> bytes:
    """The header line of a sealed backup (6.25)."""
    return (canonical_json({'created': created, 'format': 'tsm-backup', 'id': backup_id,
                            'version': 1}) + '\n').encode('utf-8')


def parse_backup_header(data: bytes) -> dict:
    """The header of a sealed backup file whose first bytes are `data`:
    {created, id, headerHash, ageOffset}, or BadBackupHeader."""
    end = data.find(b'\n', 0, BACKUP_HEADER_MAX + 1)
    if end < 0:
        raise BadBackupHeader('no header line')
    line = data[:end + 1]
    try:
        header = json.loads(line.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise BadBackupHeader('not JSON') from None
    if not isinstance(header, dict) or set(header) != {'format', 'version', 'created', 'id'}:
        raise BadBackupHeader('members')
    if header['format'] != 'tsm-backup' or header['version'] != 1:
        raise BadBackupHeader('format')
    if not isinstance(header['created'], str) or not _TIMESTAMP.match(header['created']):
        raise BadBackupHeader('created')
    if not isinstance(header['id'], str) or not _BACKUP_ID.match(header['id']):
        raise BadBackupHeader('id')
    if line != backup_header(header['created'], header['id']):
        raise BadBackupHeader('not canonical')
    if not data[end + 1:].startswith(b'age-encryption.org/v1\n'):
        raise BadBackupHeader('no age file after the header')
    return {'created': header['created'], 'id': header['id'],
            'headerHash': hashlib.sha256(line).hexdigest(), 'ageOffset': end + 1}


# --------------------------------------------------------------------------
# Workload machines (protocol.md 6.27-6.32): enrollment requests and
# tokens, enrollment policies, group member statements, release statements,
# and the headers of KMS-sealed bundles and sealed state.
# --------------------------------------------------------------------------

ADMISSION_FIELDS.update({
    'tsm-enroll-request-v1': ['group', 'device', 'identity', 'approverEd25519',
                              'approverMlDsa65', 'slotKey', 'platform', 'versions', 'created',
                              'nonce'],
    'tsm-enroll-policy-v1': ['id', 'group', 'issuer', 'created', 'expires', 'rules', 'tokens',
                             'agents', 'maxMembers', 'confirm', 'staleAfter'],
    'tsm-groupmembers-v1': ['group', 'version', 'members', 'approvers', 'written', 'writer'],
    'tsm-release-v1': ['id', 'scope', 'program', 'platform', 'version', 'previousHash', 'hash',
                       'released', 'releaseKey'],
    # A release statement naming further digests (an image release's
    # `images`): the same members, then `images`, so no digest is added
    # after signing (6.31).
    'tsm-release-v2': ['id', 'scope', 'program', 'platform', 'version', 'previousHash', 'hash',
                       'released', 'releaseKey', 'images'],
})


def document_signed_bytes(label: str, obj: dict) -> bytes:
    """The signed bytes of a document of 6.23 and 6.27-6.31: lps(label),
    then lps of each member in order; an object or array member is its
    canonical JSON, a number its decimal text, an absent one empty."""
    return admission_signed_bytes(label, obj)


ENROLL_TOKEN = re.compile(r'tsmenroll1\.([a-z0-9][a-z0-9-]{2,31})\.([a-z2-7]{16})\.'
                          r'([A-Za-z0-9_-]{43})\Z')


class BadEnrollToken(ValueError):
    """A text that is no enrollment token."""


def parse_enroll_token(text: str) -> dict:
    """{group, id, secret} of `tsmenroll1.<group>.<id>.<secret>`."""
    m = ENROLL_TOKEN.match(text.strip())
    if not m:
        raise BadEnrollToken('format')
    secret = m.group(3)
    if base64.urlsafe_b64encode(base64.urlsafe_b64decode(secret + '=')).decode().rstrip('=') \
            != secret:
        raise BadEnrollToken('secret')
    return {'group': m.group(1), 'id': m.group(2), 'secret': secret}


def enroll_token_key(secret: str) -> bytes:
    """The token's proof key: HKDF-SHA-256 over its 32 secret bytes, salt
    `tsm-enroll-token-v1`."""
    return hkdf(base64.urlsafe_b64decode(secret + '='), b'tsm-enroll-token-v1', b'', 32)


def enroll_binding(request: dict) -> str:
    """The binding a platform proof carries: SHA-256 of the request's signed
    bytes, lower-case hex."""
    return hashlib.sha256(document_signed_bytes('tsm-enroll-request-v1', request)).hexdigest()


class BadSealedHeader(ValueError):
    """A first line that is no bundle's or sealed state's header."""


SEALED_HEADERS = {
    'tsm-bundle': {'created', 'expires', 'format', 'id', 'kms', 'nonce', 'version',
                   'wrappedKey'},
    'tsm-sealed-state': {'created', 'format', 'id', 'kms', 'member', 'nonce', 'stateVersion',
                         'version', 'wrappedKey'},
}
KMS_PROVIDERS = ('aws', 'gcp', 'azure')


def sealed_header(fields: dict) -> bytes:
    return (canonical_json(fields) + '\n').encode('utf-8')


def parse_sealed_header(data: bytes) -> dict:
    """The header of a KMS-sealed bundle or sealed state (6.30, 6.31): the
    header object, the AAD (the header line) and where the ciphertext
    starts, or BadSealedHeader."""
    end = data.find(b'\n', 0, 4097)
    if end < 0:
        raise BadSealedHeader('no header line')
    line = data[:end + 1]
    try:
        header = json.loads(line.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise BadSealedHeader('not JSON') from None
    if not isinstance(header, dict) or header.get('format') not in SEALED_HEADERS:
        raise BadSealedHeader('format')
    if set(header) != SEALED_HEADERS[header['format']] or header['version'] != 1:
        raise BadSealedHeader('members')
    kms = header['kms']
    if not (isinstance(kms, dict) and set(kms) == {'provider', 'key'} and
            kms['provider'] in KMS_PROVIDERS and isinstance(kms['key'], str) and kms['key']):
        raise BadSealedHeader('kms')
    if len(base64.b64decode(header['nonce'])) != 12:
        raise BadSealedHeader('nonce')
    for name in ('created', 'expires'):
        if name in header and not _TIMESTAMP.match(header[name]):
            raise BadSealedHeader(name)
    if line != sealed_header(header):
        raise BadSealedHeader('not canonical')
    if len(data) < end + 1 + 16:
        raise BadSealedHeader('no ciphertext')
    return {'header': header, 'aadHex': line.hex(), 'cipherOffset': end + 1,
            'dataKeyId': header['format'] + ':' + (header['member'] if
                                                   header['format'] == 'tsm-sealed-state'
                                                   else header['id'])}
